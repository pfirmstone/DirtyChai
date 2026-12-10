# TODO — `javax.security.auth.Subject`: thread-propagation contract

**Scope of this document.** A punch-list of defects and required additions for the
thread-propagation documentation on `Subject`. Produced as advisory analysis under
`AI_POLICY.md` Zone U (§4, "describe required changes") — it contains **no drafted
JavaDoc prose**, only a specification of what the documentation must state. Human-authored
wording required; no AI trailer on any commit that acts on this list.

**Target file.** `src/java.base/share/classes/javax/security/auth/Subject.java`
(line references below are against the working tree as of 2026-11-29, after the code
fixes in section 6; re-check offsets before editing).

**Reference for the wording.** `SECURITY_MODEL.md` section 10.3, "Thread creation inside
`callAs(...)`", now states the propagation rules and the capture table. The javadoc should
agree with it and can point to it.

**Dates.** Entries labelled 2026-07-26 were written in the same session as those labelled
2026-11-29; the earlier label came from a wrong date in that session and should not be read as
when anything happened.

**Second punch-list.** Section 7 holds the Phase 2 merge security-impact assessment for the
upstream tag merge `jdk-27+7` (assessed 2026-12-06). It is a separate subject from the `Subject`
javadoc list in sections 0-6 and uses the finding schema of `MERGE_SECURITY_ASSESSMENT_RUBRIC.md`
section 8. Same rules: analysis only, no drafted code; a human authors every remediation.

---

## 0. Authoritative statement of actual behaviour (project lead, 2026-07-26)

> A binding cannot survive the extent on a platform thread. Only virtual threads propagate
> and outlive the original binding.

This is the reference point for the whole list: **the implementation is correct; the
documentation is wrong.** The doc describes propagation to all spawned threads, which does
not happen. Every defect below is a documentation defect, not a code defect.

Refined 2026-11-29, after tracing and tests (all intended, per the project lead):

- A platform thread forked in a `StructuredTaskScope` does see the Subject, through standard
  `ScopedValue` inheritance, bounded by the scope (RL-DIRTYCHAI-0023). So the rule is "a
  binding never outlives the extent on a platform thread", not "platform threads never see it".
- Superseded 2026-12-06 by the project lead: workers of a platform `ThreadFactory` created
  inside `callAs` do NOT carry the creator's principals (the factory captures with
  `getStackContext()`, like every other creation path). Inherited principals without the
  Subject would surprise developers; pooled platform work that needs the user runs its task in
  `Subject.callAs(...)` in the worker (`SECURITY_MODEL.md` 10.3, 11.6.1).

Two consequences follow, and they pull in opposite directions:

1. Platform threads do not propagate, so no binding can escape the extent that way.
2. Virtual threads do propagate **and their inherited binding can outlive the granting
   `callAs` extent** — bounded by the child task's lifetime, not by the extent that granted
   the authority. This is the security-relevant fact and it is currently obscured.

---

## 1. Structural finding — fix once, not twice

The **"Thread propagation" block is duplicated verbatim** in two places:

- `callAs(...)` — approx. lines 500-521
- the `doAs` variant documented as "intended for user identity" — approx. lines 671-692

Both copies carry every defect listed in §2. Any correction must be applied to both, or
the text extracted to one canonical location and cross-referenced. Leaving two copies is
itself a defect: they will drift.

---

## 2. Defects in the current text

- **[BLOCKER] It documents propagation that does not occur.** "Any threads spawned during
  the execution of `action` will inherit the current subject" (~505-507, dup ~672-674) is
  **false**: only virtual threads propagate. A reader relying on this will assume a
  platform thread carries the user identity when it does not — and will therefore assume
  authority is present where it is absent.

- **[BLOCKER] It conceals that inherited authority outlives the granting extent.** "The
  inherited subject is active for exactly the lifetime of the spawned task and cannot leak
  beyond it" (~511-512, dup ~679-680) is technically true of the *child task*, but "it" is
  read by every reasonable reader as the `callAs` extent. A propagated virtual thread can
  still be running, holding the user's identity, after `callAs` has returned. The document
  must state which boundary bounds the authority, and say plainly that it is not the
  granting extent.

- **The OpenJDK-divergence paragraph is wrong as written** (~514-520). It claims
  "propagation occurs for all spawned threads regardless of whether structured concurrency
  is used." Propagation is virtual-thread-only. The genuine divergence from OpenJDK — if
  any remains — needs restating in terms of *which virtual threads* propagate (see §4 Q1),
  not all threads.

- **The rule is not derivable from the text.** "All spawned threads inherit" (~505) and
  "Executor tasks do not inherit" (~521) are presented as two unrelated facts with no
  unifying principle. Even once corrected to virtual-only, a reader cannot predict cases
  not listed: a pool created inside the extent, a `ForkJoinPool.commonPool()` task, a
  `CompletableFuture` continuation.

- **The Executor carve-out is given without rationale**, so it reads as arbitrary and
  inconsistent with the claim immediately above it. **It is also false as written** (~518,
  dup ~689): tasks submitted to `Executors.newVirtualThreadPerTaskExecutor()` do inherit, as
  the submitter's Subject. See section 4, "New facts".

- **Implicit propagation is presented purely as convenience** ("without requiring explicit
  propagation by the caller", ~508-509) with no counterweight. That is the
  `InheritableThreadLocal` rationale; nothing explains why `ScopedValue`'s bounded model
  exists or what it protects against.

- **Class-level documentation (~59-62) scopes user identity to `callAs(Subject, Callable)`
  only** — it never mentions the multi-Subject `callAs(Callable, UserSubject...)`, which is
  the form that carries more than one identity and the one JGDMS dispatches through.

- **"compatible with virtual threads" (~70) asserts nothing checkable** — and is now known
  to be the load-bearing distinction in the whole model, so it must say what the
  compatibility consists of.

- **Prose defects in the `doAs`-variant block (~665-668):** an incomplete sentence ("The
  ScopedValue Subject for the duration of action, remains available..."), the possessive
  error "Principal's", and a run-on that makes the ACC-snapshot-vs-`ScopedValue`
  distinction hard to parse.

- **Contract and advice are not separated.** "will inherit" (a guarantee) and "should
  explicitly call `callAs`" (advice) sit at the same level, with no `@apiNote` /
  `@implNote` split, so a reader cannot tell what is promised from what merely happens to
  be true today.

---

## 3. Required additions

- **The governing principle, stated once:** identity attaches to the *task*, not the
  *thread*. A virtual thread is one-per-task, so propagation and task scope coincide; a
  platform thread is a pooled, long-lived resource shared across unrelated tasks, so
  identity must attach to the submission instead. Every case below then follows from the
  principle rather than being enumerated.

- **The normative virtual-vs-platform rule**, stated as the contract it now is, and what a
  child observes (`current()` / `currentAll()`).

- **The lifetime boundary, explicitly.** State that a propagated binding is bounded by the
  *child task's* lifetime and may outlive the granting `callAs` extent — and, if that is
  intended, why it is safe (or what the caller must do about it).

- **What happens on a platform thread**, stated positively rather than by omission: no
  propagation, therefore no identity, therefore authorization fails closed.

- **Why Executor-submitted tasks are excluded**, tied to the same principle: pooling and
  reuse mean identity must attach to the submission, not the thread.

- **A cross-reference to the supported crossing mechanisms** for pooled threads: capture at
  submit, re-establish around the task on the worker, unbind at completion
  (`SubjectAwareExecutor`); or create the platform `ThreadFactory` / executor inside the
  intended scope, so its workers carry that scope's principals (`SECURITY_MODEL.md` 10.3,
  11.6.1), with the caution that a factory created lazily inside one user's request stamps
  that user into all its workers.

- **Multi-Subject semantics:** whether all elements propagate, and whether a child sees the
  full set or only the first.

- **`WorkerSubject` vs `UserSubject` propagation** — which scope each belongs to, and that a
  platform thread's natural ambient identity is the workload identity. This is what makes
  the rule principled rather than a special case.

- **Permission semantics:** whether inheritance is itself a checked operation; what
  `AuthPermission("callAs")` is required where; and the fact that an inherited identity
  confers authority without a check at the inheritance point.

- ~~**Interaction with the `STACK_CONTEXT` guard**~~ — **obsolete.** `STACK_CONTEXT` was
  removed 2026-11-29; `doAs` now captures its code-only context with
  `AccessController.getStackContext()`. Nothing to document beyond `doAs`'s boundary.

- **Interaction with `doAs`'s ACC snapshot** — what a child sees when both a `ScopedValue`
  subject and an ACC snapshot are live, since the duplicated block appears on that method.

- **The read-only requirement** — `callAs` rejects a non-read-only subject. An inherited
  subject is the same object `callAs` checked: `callAs` binds a private copy of the array and
  checks the copy, so nothing unchecked can reach a child. State that the binding is a copy.

- **Exceptions:** re-binding does not change a task's behaviour; an unchecked exception from a
  virtual-thread task reaches its `UncaughtExceptionHandler` unwrapped (fixed 2026-11-29).

- **Detection guidance:** a platform thread started inside a bound extent silently has no
  user identity. Say how that is detected, since it fails closed and therefore quietly.

---

## 4. Open questions — trace before documenting

**All three are answered** (below), and the answers are now covered by Zone T tests (section
6). Q2 is obsolete: `STACK_CONTEXT` no longer exists.

1. Do **all** virtual threads propagate, or only those forked within a
   `StructuredTaskScope`? This determines what the OpenJDK-divergence paragraph should say.
2. Does the `STACK_CONTEXT` binding propagate to spawned threads?
3. For `callAs(Callable, UserSubject...)`, does a child see the full set via `currentAll()`
   or only the outermost element?

### Answers from a source trace (2026-11-29, trunk `a10e9857329`; read, not executed)

Mechanism: DirtyChai does **not** propagate the Subject through `ScopedValue` inheritance. The
virtual-thread `Thread` constructor copies `SubjectAccess.scoped()` into the private field
`Thread.scopedSubject` (`Thread.java` ~895); the platform constructor sets it empty (~847).
`Thread.runWith` (~1796) re-binds a non-empty snapshot with `callAs` around the whole task.
Both virtual-thread run paths go through `runWith` (`VirtualThread.java` ~481,
`ThreadBuilders.java` ~447).

- **Q1: all virtual threads, not only `StructuredTaskScope` forks.** No scope is involved.
  Write the divergence paragraph from these facts:
  - The snapshot is taken when the thread is **constructed**, not when it is started. A
    virtual thread constructed inside the extent and started after `callAs` returns still
    runs as the Subject. One constructed outside and started inside does not.
- **Q2: `STACK_CONTEXT` does not propagate.** Only the `Subject[]` is copied. Stock
  inheritance could carry it only to a fork started inside `AccessController.getContext`,
  and no code does that.
- **Q3: the full set.** The child is re-bound with the whole array, so `currentAll()` in the
  child returns every element.

### New facts the trace turned up, which the javadoc must reflect

- **[BLOCKER, doc] The Executor sentence (~521) is false for
  `Executors.newVirtualThreadPerTaskExecutor()`.** That executor constructs each virtual
  thread on the submitting thread (`ThreadPerTaskExecutor.java` ~212, ~262), so a task
  submitted inside the extent inherits the Subject. The rule that does hold is about the
  thread's kind and where it is constructed, not about whether an Executor is used. A pooled
  platform executor does not inherit. **The behaviour is intended** (operator 2026-11-29:
  "A server can use an Executor with virtual threads to respond to listeners using it's
  Subject."). The javadoc is what's wrong, so document this as the supported pattern. Say
  which Subject the task gets: the one bound on the thread that **submits** it, at the time
  it submits. A notification submitted while handling a client's call therefore runs as
  that client, not as the server.
- **Platform threads are not completely excluded.** Stock `ScopedValue` inheritance
  (`Thread.java` ~408-421, called at start ~1752) still gives a platform thread forked in a
  `StructuredTaskScope` the parent's Subject, bounded by the scope. That is OpenJDK
  behaviour. The text should say "a platform thread never carries the Subject beyond the
  extent", not "platform threads never see it". **Intended** (operator 2026-11-29,
  RL-DIRTYCHAI-0023): document it as intended behaviour.
- **[FIXED 2026-11-29, tested by `CallAsDefensiveCopyTest`] The bound array was the caller's
  own array.** `callAs(Callable,
  UserSubject...)` checks that each element is read-only, then binds the varargs array by
  reference (`rNull` returns it, `callNoCheck` binds it). `NoCheck.current()` and the
  virtual-thread snapshot also hand it out uncloned. A caller that passes an explicit array
  and writes into it later changes the bound identity after the read-only check, and that
  includes virtual threads that captured it. The fix candidate is a defensive clone at the
  public entry points. This is a code change, so a human writes it. **Accepted** (operator
  2026-11-29: defensive copy). Clone it before the read-only check, not after, so the
  check and the binding see the same elements. Only one public method takes a varargs
  array (`callAs(Callable, UserSubject...)`, ~592). After the copy, the array bound
  internally is private, so the uncloned internal hand-offs (`NoCheck.current()`, the
  virtual-thread snapshot) stay safe as long as nothing inside the JDK writes to it.

---

## 5. Constraints on the fix

- **Authoring:** JavaDoc is production/shipped documentation in the divergent security core.
  Under `AI_POLICY.md` as ratified, Zone D is **not adopted** — a human writes the wording.
  This list describes *what to say*, not *how to say it*.
- **Commit trailers:** Zone U forbids AI trailers. No `Co-Authored-By` for AI on commits
  acting on this list.
- **Apply to both duplicate sites** (§1) or extract to one.

---

## 6. Progress log

**2026-07-26 — project lead, first pass.** Site 1 (`callAs`, ~505-511) corrected:
propagation now scoped to VirtualThread, and the unenforceable "cannot leak beyond it"
clause removed.

Resolved:
- §2 blocker 1 — at site 1 only.
- §2 blocker 2 — no longer states a false containment guarantee; now silent on the
  boundary rather than wrong about it (see remaining item below).

Outstanding, in priority order:
1. **Site 2 (~674-680) not updated** — still reads "Any threads spawned" and "cannot leak
   beyond it". The two copies have now drifted and the file contradicts itself. §1 applies:
   fix both or extract to one.
2. **Divergence paragraph now self-contradicting** (~518, dup ~687): "all spawned threads"
   contradicts the corrected sentence above it. Correct the noun, or delete the paragraph
   entirely if §4 Q1 resolves to "only StructuredTaskScope forks propagate" (in which case
   there is no divergence to describe).
3. **Authority outliving the granting extent is still unstated.** The remaining sentence is
   accurate but bounds the binding by the child's lifetime without saying that this may
   exceed the `callAs` extent.
4. **Platform threads excluded only by omission** — state positively, with the fail-closed
   consequence.
5. **Markup:** the sentence at ~511 lost its `<p>` and now renders joined to the preceding
   paragraph.
6. §3 additions all still outstanding.

**2026-11-29 — code fixes by the project lead (uncommitted at the time of writing).** These
change what the javadoc must describe:

- `callAs(Callable, UserSubject...)` clones the caller's array first, then checks and binds
  the copy (closes aliasing and the check-then-copy race).
- `AccessController.getStackContext()` added: the `getContext()` snapshot without folding in
  the scoped subjects. Every thread-creation site uses it except `Thread.ofPlatform().factory()`,
  which keeps `getContext()` (table in `SECURITY_MODEL.md` 10.3).
- `Subject.doAs` uses `getStackContext()`; `STACK_CONTEXT` and its two guards are removed.
- `callNoCheck` rethrows `RuntimeException` unwrapped.
- `Thread`'s constructor taking `canCreatePlatformThread` now passes `characteristics`
  instead of `0`, so `new Thread(..., false)` no longer inherits thread-locals and the context
  class loader.
- Shipped `java.security`: `policy.provider` now names `ConcurrentPolicyFile`.

Zone T tests covering these (each with recorded negative controls):
`test/jdk/ai/javax/security/auth/Subject/` `CallAsDefensiveCopyTest`,
`SubjectThreadPropagationTest`, `VirtualThreadUncaughtExceptionTest`;
`test/jdk/ai/java/lang/Thread/ThreadCtorInheritThreadLocalsTest`;
`test/jdk/ai/java/security/Policy/DefaultPolicyProviderTest`. Run so far against the existing
image with the changed classes patched in, not yet on a full rebuild.

`SECURITY_MODEL.md` sections 10.2, 10.3, 11.2-11.6 updated to match (2026-11-29).

Javadoc items still outstanding, in priority order (offsets as of 2026-11-29):
1. **Both "Thread propagation" blocks** (~500-521 `callAs`, ~671-692 `doAs` variant): the
   `doAs` copy still says "Any threads spawned" (~673) and "cannot leak beyond it" (~679);
   both divergence paragraphs still say "all spawned threads" (~515, ~686); both Executor
   sentences are false for virtual per-task executors (~518, ~689). Fix both or extract to
   one, and align with `SECURITY_MODEL.md` 10.3.
2. **State that a virtual thread's binding can outlive the `callAs` call**, and that the
   snapshot is taken at construction, on the constructing thread.
3. **Platform threads:** no current Subject, stated positively; the `StructuredTaskScope`
   fork exception; principal-aware pooled work via `Subject.callAs(...)` in the worker (a
   platform factory does not pass principals on).
4. **"compatible with virtual threads"** (~70) still asserts nothing checkable.
5. Remaining §2 and §3 items.
6. `AccessController.getStackContext()`'s own javadoc and the comment in its body: the
   comment refers to a StackWalker implementation, but the stack walk is native.

---

## 7. Merge security-impact punch-list: upstream `jdk-27+7` (assessed 2026-12-06)

Produced under `AI_POLICY.md` section 8 Phase 2 and `MERGE_SECURITY_ASSESSMENT_RUBRIC.md`.
Analysis only. Escalate every C3 and C2b to the human owner; the remediations are Phase 3,
human-authored (Zone D not adopted).

### 7.1 Population and method

- **Delta assessed:** `jdk-27+6` (`6165daf03c8`) to `jdk-27+7` (`62c7e9aefd4`): 103 commits,
  530 files. Merged by `5f1e0c1bd42` (2026-11-25). Source: `git diff` of those two commits.
- **Scans run:** removed-line tokens (rubric R1-R3) over the `src/` diff; added-line
  sensitive-operation tokens over non-hotspot `src/`; the R3 infrastructure-file list; a grep for
  protection-domain and permission tokens over the hotspot diff; the diffs of every java.base,
  jdk.security.auth, jdk.jartool and jdk.jlink file read in full; mediation-token counts compared
  between merged and upstream for the `src/` files among the 40 where the merge result differs from both parents.
- **Not done:** polpAudit was not run; hotspot GC/JIT and java.desktop files were grepped, not
  read in full; the build was not re-run on a Unix host.
- **Not caused by this tag, found while testing:** 7-003. Its files are not in the delta.

### 7.2 Findings

| id | loc | op | category | remediation (human-authored) | placement | model_ref | confidence |
|---|---|---|---|---|---|---|---|
| M27+7-001 | `src/jdk.security.auth/share/classes/com/sun/security/auth/module/UnixSystem.java` (static initialisers and constructor) | FFM rewrite (upstream `eda15aa19c3`, 8277489) replaces `System.loadLibrary("jaas")`; native linker, confined arena, symbol lookups and `reinterpret`, none privileged | C2 and C3, **S** (file not forked, no conflict) | `doPrivileged` in `UnixSystem` (holder `N`), never in `UnixLoginModule.login()`; see 7.3 | the static setup and the constructor's `try (Arena ...)` block only | section 7, section 12 bootstrap abuse (rubric section 5) | high |
| M27+7-002 | `src/java.base/unix/classes/sun/nio/fs/UnixSecureDirectoryStream.java:229-233` | upstream 8367284 allows a null target directory (the working directory); the fork's SecurityManager block still calls `that.ds.directory().resolve(to).checkWrite()` | C3, **C** by effect, clean textual merge of a fork-divergent file | with a null target, `checkWrite` on the destination resolved against the working directory; not a `doPrivileged` | the method boundary, `move` | section 4 guarantee 2; section 15 invariant 5 | high |
| M27+7-003 | `src/java.base/share/classes/java/lang/foreign/SymbolLookup.java:274-277` and `:382-384`; `src/java.base/share/classes/jdk/internal/foreign/SystemLookup.java:139-141` | after the real guard `NativeInvocationPermission(lib).checkGuard(null)`, the lookup calls `MemorySegment.ofAddress` and `.reinterpret`, which check `address-memory-segment` and `reinterpret-memory-segment` on the caller's stack | C2 | `doPrivileged` around only the `ofAddress` and `reinterpret` calls; `checkGuard` stays on the live stack | the three lookup lambdas | rubric section 2 placement rule | high (observed) |

**Effects.**
- **7-001.** Needs `NativeInvocationPermission("native-linker")`,
  `NativeMemoryPermission("confined-arena")` and `("reinterpret-memory-segment")`, and a
  `NativeInvocationPermission(<lib>)` per resolved symbol, from the caller's stack. The old code
  needed `NativeInvocationPermission("jaas")` only. The setup is in `static final` initialisers, so
  the first denied caller fails initialisation; every later `new UnixSystem()` gets
  `NoClassDefFoundError`, which `UnixLoginModule` does not catch. Fails closed (login denied), but
  ordering-dependent. Impact falls on any application using `UnixLoginModule`; JGDMS has no
  references to either class.
- **7-002.** Fails closed: `NullPointerException` after the source `checkWrite`, so the file is not
  moved and the new feature is unusable under a SecurityManager. A null-guard that skips the
  destination check would become a hole.
- **7-003.** Every FFM user that resolves a symbol needs two raw-address permissions for operations
  it never performs. Observed on the built Windows image through
  `Linker.nativeLinker().defaultLookup().find("strlen")`.

### 7.3 Decisions already taken (project lead, 2026-12-06)

- `default.policy` is obsolete and a deployed policy carries no `AllPermission`; polpAudit
  determines policy. A `default.policy` grant is never mitigation. Every permission above must be
  recorded by polpAudit against the code that needs it.
- The permission checks stay in java.base as the public authority guards. The code that needs the
  permissions as plumbing uses `doPrivileged`. Do not add an unguarded internal path around them.
- Use the plain form `doPrivileged(action)`, not `doPrivileged(action, context, perms)`. Permissions
  named in code are static and can cause blocking permission checks; polpAudit determines the
  permissions at deployment. The privileged block is still bounded by the calling class's own code
  source (`LimitedDoPrivilegedBoundTest`), so grants are listed against java.base for 7-003 and
  against `jrt:/jdk.security.auth` for 7-001. The rubric's preference for the named-permission form
  (`MERGE_SECURITY_ASSESSMENT_RUBRIC.md` sections 2, 4 and 6) therefore does not apply here; see 7.7.
- For 7-001 the holder pattern was chosen: the nested class `N` holds the FFM setup and does the
  work in its private constructor, and `new N()` runs inside one `doPrivileged` in the `UnixSystem`
  constructor, so the static setup and the constructor work share one privileged scope.

### 7.4 Open questions

1. `downcallHandle` and `reinterpret` are `@CallerSensitive` and call `Reflection.ensureNativeAccess`.
   Trace what `getCallerClass()` returns when they run inside the `doPrivileged` lambda.
2. How does polpAudit attribute permissions requested during class initialisation? Confirm the
   7-001 grants appear in a generated policy.
3. Does the polpAudit workload exercise `UnixLoginModule.login()` on Unix? If not, the deployed
   policy lacks the grants and login is denied.

### 7.5 Zone T tests (AI-authored, `@author` tag naming the model; group `tierAI`)

| test | covers | status |
|---|---|---|
| `test/jdk/ai/java/lang/foreign/SymbolLookupPlumbingPermissionTest.java` | 7-003 | run on the Windows image and on Linux x86_64: 5 of 6 pass, the non-viral check FAILS (expected until fixed); policy-side flip passes all granted-phase checks; mutation removing the `ofAddress` guard fails "direct ofAddress denied" (Windows). The `reinterpret` mutation was not run. |
| `test/jdk/ai/com/sun/security/auth/module/UnixSystemCallerPermissionTest.java` | 7-001 | run on Linux x86_64 (2026-12-07). Upstream FFM `UnixSystem`: 2 of 4 fail (first construction denied with `native-linker`, then `NoClassDefFoundError`). Working-tree holder `N` with `doPrivileged`: 4 of 4 pass. Same class with the `doPrivileged` removed: 2 of 4 fail again. |
| `test/jdk/ai/java/nio/file/SecureDirectoryStreamMoveCwdTest.java` | 7-002 | run on Linux x86_64 (2026-12-07). Merged file: 2 of 4 fail (`NullPointerException` instead of `SecurityException`, and the granted move fails). Naive null-guard mutation: the file moves without destination write permission, caught by the hole-side checks. |

The first Linux runs used an image that predates the jdk-27+7 merge, with the working-tree classes
loaded by `--patch-module`. A full rebuild of the working tree on Linux x86_64 (release, 27 minutes,
2026-12-07) then gave the same results with nothing patched: `UnixSystemCallerPermissionTest` 4 of 4,
`SecureDirectoryStreamMoveCwdTest` 2 of 4 fail, `SymbolLookupPlumbingPermissionTest` 5 of 6. Not run
on macOS. The expected-red checks keep `tierAI` red until the fixes land, by design.

Whole `tierAI` on that rebuild: 32 passed, 3 failed. Two failures are the expected-red tests above. The
third, `ai/au/zeus/jdk/authorization/tool/SecurityPolicyWriterSocketTest`, **fails intermittently and
is not a regression from this merge**: the replay under the policy that polpAudit wrote fails with
`AccessControlException` for `PropertyPermission "jdk.net.ephemeralPortRange.low" read`, raised in the
static initialiser reached from `SocketPermission.inRange` while `ConcurrentPolicyFile.implies` is
evaluating a `SocketPermission`. On the **pre-merge Linux image** (built 2026-11-16 from `76ecc4f367f`)
the same test failed 4 of 9 runs and passed 5 (2026-12-07); a rebuild of `76ecc4f367f` and of
`a10e9857329` each failed their one run. In passing runs the written policy contains both
`ephemeralPortRange` permissions; in failing runs it does not, so polpAudit's recording of that
property read is non-deterministic. A bisect is therefore meaningless for this test.

**Cause found (2026-12-07), a polpAudit gap, not a merge effect.** The audited workload never reads the
property: the audit runs against an empty policy, so `SocketPermissionCollection.implies` has nothing to
compare and never reaches `inRange`. `SocketPermission$EphemeralRange` is first initialised by the
writer's own shutdown thread (`-Xlog:class+init`: "SecurityPolicyWriter policy creation thread"), when
`SecurityPolicyWriter`'s grant loop calls `pc.implies(p)` on a `Permissions` collection that now holds
SocketPermissions. That read goes through `checkPermission` and is recorded into `domainPermissions`
(a `ConcurrentHashMap`) while the loop is iterating the same map. A new key whose bucket lies after the
iterator's position is written; one whose bucket lies before it is not. The key hash comes from the
code-source URI, so the outcome depends on the path of the classes directory and nothing else: the same
audit child, same workload, run from 20 copies of the classes in differently named directories, recorded
the property in 2 and lost it in 18 (20 repeats from one directory: 0 of 20). In the recorded runs the
test-classes grant (the one holding the SocketPermissions) is written first and `java.base`
`java.net.SocketPermission` after it; in the lost run the order is reversed. The read is a genuine
requirement of the deployed policy, because any policy holding a SocketPermission triggers it under the
real SM, so the replay failure is correct and the written policy is incomplete. Options, for a human to
choose and write: (a) re-iterate until `domainPermissions` stops growing, which fixes this instance and
any like it where the writer's own evaluation triggers a read; (b) have the writer add the two
`ephemeralPortRange` reads to a `java.net.SocketPermission` grant whenever it writes a SocketPermission,
which is deterministic but is a list that must be kept current; (c) evaluate against a populated policy
during the audit so the code paths run under the SM. (a) is smallest. `prePolpAudit` is not a fit as it
stands: it only decorates a grant whose domain was already seen. Status of the test: flaky by path until
one of these is done.

**Verified by instrumentation (2026-12-08), recursion ruled out.** `SecurityPolicyWriter` copied to a
scratch directory, instrumented, compiled with `--patch-module java.base` over the 2026-11-16 image
(`76ecc4f367f`; the source file is identical at `a10e9857329`), and run on the same audit child from 22
differently named classes directories. In a lost run: `ITER-START mapSize=19`; both `ephemeralPortRange`
reads are recorded on the writer thread with `added=true` and `inMap=true` (map size 20, key
`jrt:/java.base/java.net.SocketPermission`); `ITER-END mapSize=22`; that entry is then reported as
never visited by the iterator. So the permission reaches `domainPermissions`, no recursion guard drops
it, and the loss is the iterator missing entries added during iteration. 2 of the 22 directories wrote
it (in the recorded run the entry is visited after it is added). The same pass also loses **two other
domains in every run, including the recorded ones**: `jrt:/java.base/sun.net.InetAddressCachePolicy`
(PropertyPermission `sun.net.inetaddr.ttl` read, SecurityPermission `getProperty.networkaddress.cache.ttl`
and `.negative.ttl`) and `jrt:/java.base/java.net.InetAddress` (FilePermission read on
`META-INF/services/java.net.spi.InetAddressResolverProvider` under the classes directory). Whether a
replay needs them is not checked; the test replay passes in the recorded runs without them. Option (a)
above would capture all three; that it does is not tested. The instrumented source and results were in
`~/claude-scratch-dirtychai-20261208` on the Linux box; the checkout there was not touched.

**Test written (Zone T, 2026-12-08):** `ai/au/zeus/jdk/authorization/tool/SecurityPolicyWriterIterationTest`.
Audits the same loopback workload from 16 differently named class directories and requires both
`ephemeralPortRange` reads in the `jrt:/java.base/java.net.SocketPermission` grant of every written
policy, plus a replay that evaluates an in-range listen under the standard SM. Against the unmodified
writer on Linux x86_64 it **fails**: 15 of 16 directories lack the reads in one run and 14 of 16 in
another, and the replay dies with `ExceptionInInitializerError` in 11 of those. Against a scratch
mutation (a dry fixpoint pass before the write loop, not a proposed change) it **passes** 16 of 16, twice.
Not run on Windows or macOS. It does not assert the `InetAddressCachePolicy` and `InetAddress` grants,
which nothing shows to be required. Separate observation from writing it: a recorded in-range listen
port that the `localhost:0` grant already implies is dropped from the written policy, so a replay that
listens on a port above the host's ephemeral range (above 60999 on this Linux box) is denied; the audit
never saw that port, so this may be intended, but a policy audited on one random port covers a
different set of ports each time.

### 7.6 Checked, no finding

- Removed-line scan over `src/`: one hit, a CDS `assert` in `hotspot/share/classfile/moduleEntry.cpp`.
- No change to `java/security/**`, `SecurityManager.java`, `javax/security/auth/**`,
  `System.java` or `AccessController.java`.
- Hotspot delta: no `protection_domain` or `JVM_Define*` changes. The `TrustFinalFields` annotation
  (8372696) is JIT final-field folding for boot and platform loaders, parsed only in privileged code.
- Six upstream AppContext-removal commits were reverted after the merge. Mediation-token counts in
  `PrintServiceLookup` (4), `IPPPrintService` (3) and `UIManager` (6) match the pre-merge tree.
- `module-info.java` gained a qualified export of `jdk.internal.util` to `jdk.security.auth`
  (supports the 7-001 rewrite); no authorization effect.

### 7.7 Documentation corrections owed

- `MERGE_SECURITY_ASSESSMENT_RUBRIC.md` section 3a lists `NativeMemoryPermission("native-linker")`.
  The code at `Linker.java:581` checks `NativeInvocationPermission("native-linker")`. The rubric is
  the bug; correct the table.
- `MERGE_SECURITY_ASSESSMENT_RUBRIC.md` sections 2, 4 and 6 prefer the limited-privilege
  `doPrivileged(action, context, perms)` and treat full-privilege `doPrivileged(action)` as a C2b
  finding. Project lead ruling (2026-12-07): the named-permission form is not used, because the
  permissions are static and can cause blocking permission checks, and polpAudit determines them at
  deployment. The rubric needs amending so a plain `doPrivileged` bounded by the class's own grants
  is not reported as over-broad; the check moves to reviewing the polpAudit-generated grants for the
  class's code source.
