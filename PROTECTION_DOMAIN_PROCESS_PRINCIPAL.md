# ProtectionDomain and the SPIFFE process principal: stamping, AOT cache and CDS

Written 2026-11-28 by Claude Opus 5.5, JGDMS DER/transport coordinator session db3d4854, at the operator's request ("So this needs to be well documented."). Draft for the operator; DirtyChai is advise-only, and nothing in DirtyChai was changed.
Sources read: DirtyChai a10e9857329. Labels: READ (read in source), INFERRED, UPSTREAM (from upstream OpenJDK knowledge, not checked in DirtyChai), NOT CHECKED.

## Summary

- Plain CDS shares class data between processes. It does not share ProtectionDomains (PDs). Each process builds its own PD at runtime, and the PD is stamped with that process's SPIFFE principal when it is built. This is correct.
- The AOT cache with AOT class linking archives each class mirror together with its PD. A restored class then carries the PD of the process that made the archive, including that process's principal. This is wrong for any other process.
- Restored objects are raw copies made by HotSpot's C++ code. No Java code runs: no constructor, no `getProtectionDomain`, no permission check. So no Java hook can correct the principal.
- A PD must stay immutable, for virtual threads and for the ACC cache. So the principal must not be patched in after restore.

## 1. How a PD gets its principal today (READ)

`SecureClassLoader.getProtectionDomain(CodeSource, Principal[])`, at `java/security/SecureClassLoader.java:314-419`:
- returns a cached PD from `pdcache` if one exists (:333);
- once `VM.isBooted()`, takes the principals of `SpiffeCredentialManager.getInstance().getSubject()` and builds the PD with them (:345-355);
- caches the PD in `pdcache` for the loader's lifetime (:416).

For an archived class, HotSpot builds the PD at runtime by calling this method with a null explicit principal (`cds/cdsProtectionDomain.cpp:221-238`). The method then adds the process principal itself.

## 2. Plain CDS compared with AOT class linking

| Mode | What is archived | Where the PD comes from | Whose principal |
|---|---|---|---|
| Plain CDS | Class metadata, plus some heap objects (strings, module graph) (UPSTREAM) | Built at runtime (section 1) | The running process's (correct) |
| AOT class linking (`-XX:+AOTClassLinking`) | Also class mirrors with their `module` and `protection_domain` fields (READ: `cds/heapShared.cpp:819-821`) and everything reachable from them (INFERRED) | Restored from the archive | The dump process's (wrong elsewhere) |

## 3. How archived objects are restored (UPSTREAM; the files exist in DirtyChai)

- At dump time, `HeapShared` walks the objects reachable from fixed roots and copies their field bytes into the archive (`aotMappedHeapWriter.cpp`, `aotStreamedHeapWriter.cpp`).
- At startup, the region is either memory-mapped into the heap, or streamed: allocated object by object and filled in by C++ code (`aotMappedHeapLoader.cpp`, `aotStreamedHeapLoader.cpp`).
- No Java constructor or method runs. The objects hold their dump-time state.
- NOT CHECKED: with AOT class linking, some JDK classes are archived already initialised, so their static state also comes from the dump. Check whether any class on the security path is among them.

## 4. Sharing between processes

- UPSTREAM: processes mapping the same archive file share its read-only pages through the page cache; written pages are copied per process.
- RL-JGDMS-0236: JDK memory, the AOT cache included, is never shared between processes of different uids on a module.
- RL-JGDMS-0250: each remote SPIFFE ID has its own proxy uid. So sharing is allowed only between processes of the same peer. Each uid needs its own copy of the archive file: a real copy, not a hard link.

## 5. Design options

1. **Plain CDS only** (`-XX:-AOTClassLinking`). PDs are stamped per process when built, as the code does today. The extra startup gain from AOT class linking is lost.
2. **An identity-free marker, resolved at evaluation time.** The PD carries a fixed marker, "runs as the process identity", and no principal. One process-wide principal is written once at boot. The policy or `CombinerSecurityManager` adds it when evaluating a marked domain. The PD stays immutable and is safe to archive. The ACC cache stays valid, because nothing it depends on changes after boot. Requires a DirtyChai change, written by the operator.
3. **Rejected: patching the principal in C++ after restore.** It mutates an immutable PD, and in mapped mode there is no clean point before first use. It also needs the principal before the SVID can be fetched, needs two HotSpot code paths, and leaves two sources of truth.

## 6. Rules either design needs

- **Dump guard.** While CDS is dumping (`jdk.internal.misc.CDS`), add no process principal. Fail the dump if an archived PD holds principals. `cds/cdsHeapVerifier.cpp` is the natural place; NOT CHECKED what it checks today.
- **Startup identity check.** The launcher passes the SPIFFE ID it assigned to the uid (RL-JGDMS-0250). At boot the process checks that its SVID's ID matches, and refuses to start if not.
- **Before boot, deny.** A marked domain evaluated before the principal is set is denied, and the denial is not cached. NOT CHECKED that `CombinerSecurityManager` caches only grants. Test it.

## 7. Defects seen in `getProtectionDomain` (READ)

- D1. An explicit `Principal[] p` is dropped when there is no read-only SPIFFE subject: `pals` stays null (:345-355).
- D2. A PD built before `VM.isBooted()` has no SPIFFE principal, and keeps none, because it is cached in `pdcache`. Option 2 fixes this without mutation. Under option 1, NOT CHECKED whether any application-loader class is defined before boot.

## 8. Open

- Whether the DirtyChai policy reads `ProtectionDomain.getPrincipals()` directly (option 2 would need a matching change there).
- Proxy-process startup time with and without the AOT cache, to decide whether option 1's cost matters.

## Decision

2026-11-28, the operator, verbatim: "I think all the alternatives have compromises, until we have a better solution, it should remain as is." Registered as RL-JGDMS-0251. Known limitations kept: under AOT class linking a restored class carries the dump process's principal; D1 and D2 remain.

## Sharing decision

2026-11-29, RL-JGDMS-0252: plain CDS may be shared between the uids of one organisation's own service process principals within one SPIFFE trust domain (or a smaller operator-defined group), through a group-readable file. The AOT cache with linked classes, libjvm and the JDK image are never shared across uids. Proxy processes for remote peers keep one archive per SPIFFE ID (RL-JGDMS-0236, RL-JGDMS-0250).

## 9. The challenges of stamping the process principal into a ProtectionDomain

Added 2026-11-29 at the operator's request: "I think it is worth documenting the challenges of stamping ProtectionDomain with the process Spiffe Principal, regarding an absent Spiffe key server at startup as well as the requirements of immutability for virtual threads and AccessControlContext." RL-JGDMS-0251 keeps stamping as it is; this section records why it is hard, so that a better solution can be judged against it.

### 9.1 Immutability is required

- A PD is shared by every thread running code of its domain, virtual threads included. Virtual threads are many and short-lived. They inherit and capture `AccessControlContext`s, which are arrays of PDs. A PD that changed after it was built would be seen in different states by different threads, with no safe point at which to change it.
- `CombinerSecurityManager` caches verified (AccessControlContext, permission) pairs. A cached result is valid only if no PD in the context can change. Adding a principal to a PD later would leave cached results computed without it: grants missing until the cache is cleared, or a denial that never happens.
- So a PD's principals must be final when it is built. Whatever identity a PD carries must already be known when the first PD of a domain is built, and it must never change for the life of the process.

### 9.2 The SPIFFE key server may be absent at startup

- The process principal comes from the SVID, which `SpiffeCredentialManager` fetches from the SPIFFE Workload API agent (the key server) over a socket. READ: the lookup is deferred until `VM.isBooted()` because opening a `SocketChannel` needs the system class loader (`SecureClassLoader.java:340-345`).
- Before boot, no principal is available. Every PD built then has none, and keeps none, because PDs are cached in `pdcache` and are immutable (defect D2).
- After boot, the agent may still be absent: not started yet, restarting, or unreachable. NOT CHECKED what `getSubject()` does then (returns null, blocks, or throws). If it returns null, PDs built in that window also get no principal, permanently, and explicit principals are dropped as well (defect D1).
- The SPIFFE ID does not change when the SVID rotates, so rotation alone does not stale a stamped PD. An absent or late agent does.

### 9.3 Why the two requirements conflict

- Immutability needs the identity to be final before the first PD is built.
- The identity depends on an external server that may not be reachable yet.
- Every option gives something up:

| Option | Gives up |
|---|---|
| Block startup until the SVID arrives | Startup depends on the key server being available; boot classes still predate it |
| Refuse to start without an SVID (fail closed) | Availability when the agent is down |
| Build PDs without a principal and continue (today's behaviour) | Those domains never get the identity (D1, D2) |
| Pass the expected SPIFFE ID from the launcher before boot, and verify it against the SVID later | The early identity is an assertion until verified; needs a launcher that is trusted |
| Identity-free marker resolved at evaluation time (section 5, option 2) | A change to policy evaluation; a check before the principal is set must be denied and not cached |
| AOT class linking archives the dump process's PD (section 2) | The archive must be made under the uid and SPIFFE ID that will use it (RL-JGDMS-0250, RL-JGDMS-0236) |

### 9.4 Open

- What `SpiffeCredentialManager.getSubject()` does when the agent is absent.
- Whether any application-loader class is defined before boot or before the SVID arrives, and so carries an empty PD.
- Whether `CombinerSecurityManager` caches denials; if it does, a check made before the identity is known could be remembered wrongly.

## 10. Update 2026-11-29: getSubject() when the agent is absent (answers 9.4, first item)

READ, `au/zeus/jdk/authorization/spire/SpiffeCredentialManager.java`:
- If the agent cannot be reached, the client is replaced by an `UnavailableClient` and a reconnect is scheduled; no exception reaches the caller (:200-211, :171).
- `getSubject()` returns null until an SVID has arrived (:244-247); the subject is set only when one does (:491). It does not block or throw.

Consequences:
- On a proxy module with no Workload API agent (RL-JGDMS-0113), `getSubject()` is null for the life of the JVM, and the reconnect keeps retrying in the background. So a proxy JVM's PDs carry no process principal, and the AOT limitation of RL-JGDMS-0251 does not arise there.
- Defect D1 then applies to every PD the proxy JVM builds: explicit principals passed to `defineClass(..., Principal[])` are dropped. INFERRED, not traced: `RFC3986URLClassLoader.defineClassWithPrincipals` reaches that path, so a proxy loader's server principals would be lost. This needs a test.
