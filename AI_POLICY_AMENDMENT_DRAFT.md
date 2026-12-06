# DRAFT amendment to `AI_POLICY.md` — §4.2 Zone T-U (upstream-derived tests)

> **Status: DRAFT — NOT IN FORCE.** Nothing here has authority until the Project Lead ratifies it and
> folds it into [`AI_POLICY.md`](AI_POLICY.md). Until then §4.1 stands unchanged: AI may not modify any
> existing human-authored file, including upstream-derived tests.
>
> **Authorship note:** drafted with AI assistance under the Repository Documentation Exception
> (repo-root developer `.md`, not a shipped artefact), at explicit Project Lead direction on 2026-11-28.
> Not a legal opinion; the licence points in §4.2.6 should be confirmed by counsel.

**Where it goes:** insert as `### 4.2` immediately after §4.1, and apply the three consequential edits
listed in "Consequential edits" at the end of this file.

---

### 4.2 Zone T-U — AI-maintained upstream-derived tests (**PROPOSED**)

#### 4.2.1 Why this exists

OpenJDK's SecurityManager tests were written without tooling for managing policy files. Each carries
hand-maintained grants, inline policy text or a bespoke `*.policy` fixture, and upstream has since
stopped maintaining them. Under §4.1 they are human-authored, so no agent may edit them, and the fork
inherits the maintenance cost with no tool allowed to reduce it. They also fail today for reasons that
are policy grants rather than product bugs (missing `PropertyPermission "resource.bundle.debug"`,
harness jars absent from the test policy, and similar).

These tests are **definitionally divergent** under Axis B for the same reason §4.1 gives for new tests:
they exercise machinery OpenJDK removed, so they can never be offered upstream and no contribution
eligibility is lost by treating them as fork-owned.

#### 4.2.2 Scope

Zone T-U covers a file only if **all** of the following hold:

1. It is a **test** (or a policy fixture that belongs to exactly one test) under `test/`.
2. It exercises SecurityManager, `AccessController`, `Policy`, or permission behaviour.
3. It originated upstream, or was previously human-authored in this fork.
4. A **human has moved it into the `ai/` subtree** (§4.2.3).

It does **not** cover production source, shipped JavaDoc, production policy files (for example the
default java.base policy), or shared test infrastructure. Those remain human-authored, exactly as in
§4.1.

#### 4.2.3 The move is the authorisation, and a human performs it

A file enters Zone T-U only through a **human-authored commit** that moves it (`git mv`) into `ai/`
and adds its row to the provenance manifest (§4.2.5). An agent must not move a file on its own
initiative, and an agent must never edit the file at its original location. The commit is the explicit
act that changes who may edit the file, in the same way the `@author` tag does in §4.1.

Move, do not copy. A copy leaves two live tests that drift apart and both run.

#### 4.2.4 Marker: the dual `@author` tag

Every Zone T-U file carries the **original `@author` names unchanged and first**, followed by the
model as an additional `@author`. The tag keeps its §4.1 meaning:

- AI may edit a file whose `@author` tag lists a model. AI must **never remove or alter** an existing
  human name.
- If a human removes the model from the tag, the file becomes human-authored and AI-immutable from
  that moment.
- A Zone T-U file without the model in its tag is a provenance defect to be fixed before merge.

The Oracle copyright and licence header stays byte-for-byte unchanged.

#### 4.2.5 Marker: the provenance manifest

Zone T-U files are recorded in `test/jdk/ai/UPSTREAM_ORIGIN.txt`, one line per file: current path,
original upstream path, upstream tag or commit it was taken from, move date, and the moving commit.

The manifest, not a tag inside the test, carries this data, because it has not been confirmed that jtreg
tolerates unknown tags in the test header. The manifest serves two purposes:

- **Merge assessment.** During each §8 inbound merge the agent checks whether upstream touched or
  re-added any original path listed in the manifest and **reports** it. A human decides what to
  reconcile. Reconciling edits stay human-authored.
- **Outbound check.** Together with the `ai/` directory it answers "is anything here derived from
  upstream and modified by AI" without reading history.

#### 4.2.6 Modification notice and licence

OpenJDK is GPLv2 with the Classpath Exception. As read by the drafter, GPLv2 §2(a) requires modified
files to carry a prominent notice that they were changed and the date. Each Zone T-U file therefore
carries a short modification notice in its header comment (what kind of change, and the date), in
addition to the `@author` tag. Confirm with counsel.

Output of an AI is of unsettled copyright status. These files are never offered to Oracle, so the
Oracle Contributor Agreement concern in the Interim Policy does not apply, but the project must
**affirmatively accept the residual risk for these files**. This is a separate acceptance from
decision 5 in §10, which concerns Zone D.

#### 4.2.7 Rewrites must stay load-bearing

Maintainability refactors are where assertions quietly weaken. Therefore, in addition to the §4.1
requirements (state the invariant, cite `SECURITY_MODEL.md`, demonstrate load-bearing):

1. **Assertion map.** Each change records, for every original assertion or expected exception, where it
   now lives. An assertion may be removed only with a stated reason.
2. **Mutation per invariant.** For each invariant the test defends, record the mutation applied (for
   example, remove the guard, or grant the permission the test says must be denied) and the observed
   failure.
3. **Generate, then subtract the denied permissions.** The test's policy may be **generated** from
   `polpAudit` / `PolicyCondenser` output. An audit run records everything the code attempted,
   including the operation the test exists to prove is refused, so the generated policy would grant
   exactly what the test says must be denied. The author therefore:
   1. states, before generating, the **deny list**: each permission (type, target, action) the test
      must see refused, taken from the invariant being defended, never from the audit output, and
      commits it beside the test (for example `<test>.deny`) as an ordinary policy file;
   2. uses the deny list as the **starting policy** of the audit run: copies it to the working policy
      file and runs the test under `-Djava.security.manager=polpAudit` with that file. `polpAudit`
      records only permissions the loaded policy does not already imply, so each deny-list permission
      is, by construction, never written out as a new grant;
   3. takes as the **final policy** only what `polpAudit` appended after the deny-list text, dropping the
      deny-list prefix. `SecurityPolicyWriter` opens the file in append mode, so the prefix is
      byte-identical and the cut needs no policy parsing;
   4. regenerates by repeating those steps rather than by hand-editing the result.

   During the audit run the deny-list permissions are granted, which is harmless: `polpAudit` never
   refuses anything. The final policy is what the test later runs under, where they are absent.

   Constraints, checked against `SecurityPolicyWriter` at the time of drafting:
   - **One policy file only.** The tool reads `java.security.policy` (stripping a leading `=`) and builds
     its "already implied" policy from that single URL, so a deny list cannot be supplied as a second
     file. Supporting several would be a change to `SecurityPolicyWriter`, which is production source
     and human-authored. The prefix technique above needs no such change.
   - **Deny entries must be exact.** A deny entry suppresses everything it implies. A broad entry (for
     example a wildcard `FilePermission`) would silently hide other permissions the test legitimately
     needs, and the test would then fail for a reason unrelated to its purpose. Write the narrowest
     target and action, and scope it to all code so the suppression does not depend on which domain the
     audit run recorded.
   - **The tool writes some grants regardless.** It contains a fixed `prePolpAudit` table (for example
     `ReflectPermission "suppressAccessChecks"` for `java.lang.Class`). Whether those are filtered
     against the loaded policy was not established. A deny-list entry matching one of them may therefore
     reappear, which is why the check below is mandatory.

   Two checks keep this honest. The test (or its fixture) asserts that the final policy does **not**
   imply any deny-list entry, so a regeneration that reintroduces one fails visibly. The mutation
   demonstration in item 2 re-adds one deny-list permission and shows the test then fails.
   Every other generated grant is accepted only with a recorded justification, and a grant that
   widens beyond the observed target or action is narrowed (item 4). Because a deny list is
   written from intent, a test whose deny list is empty is not a permission test, and the author
   states why generation is appropriate for it.
4. **Least privilege.** A grant added to make a test pass names the narrowest permission, target and
   action that works. `AllPermission` and wildcard grants are not added.

#### 4.2.8 Shared policy tooling stays human-authored

The §4.1 prohibition on AI-authored shared infrastructure is **unchanged**. Any helper, loader, or
policy-management library used by more than one test is written by a human. Agents may use it and may
advise on it. A test-local policy fixture (used by exactly one test) is part of that test and follows
the test's marker.

#### 4.2.9 Group and greenness

`tierAI` is defined as expected-GREEN (§4.1), so a failing migrated test must not enter it unannounced.

> **Open decision (recommended default shown):** a migrated test lives in `tierAI_migrating`
> (non-gating, listed in `TEST.groups`) until it passes, then moves to `tierAI`. Entries are never
> deleted from a group without a human-authored commit that records why. The count of tests in
> `tierAI_migrating` is reported in every status update so the group cannot become a place failures
> are hidden.

The original tier1 entries for a moved test are removed in the same human commit. Record the coverage
change in the commit message.

#### 4.2.10 Pilot cap

Until the Project Lead extends it in writing, Zone T-U is limited to **at most five tests**, chosen
from failures in which the defect is in the test's **own** code or its single-test policy fixture (for
example a missing grant in the test's own `.policy` file, or a test that lazily loads a class from inside
its own `Policy` after the SecurityManager is installed). Do not pilot on a failure whose fix lies in
production source or in a production or shared policy (for example the default java.base policy or the
jtreg harness policy): those stay human-authored, so moving the test would not fix it. Where the cause is
not yet established, for example whether production behaviour differs from stock OpenJDK, establish it
before the move, so the pilot does not hide a production defect. After the pilot,
review: were assertion maps and mutations recorded, did the manifest catch anything at a merge, and
did the failure rate in `tierAI_migrating` fall.

#### 4.2.11 What this does not change

- **Zone D remains not adopted.** AI still originates no production source and writes no production
  policy.
- **Anti-circularity (§4.1) applies unchanged.** A single change must never rely on AI-authored code
  corroborated solely by AI-authored tests. Zone T-U strengthens this: production fixes for a failing
  migrated test are written by a human, so the test remains an independent check on them.
- **Outbound.** No Zone T-U file appears in an outbound OpenJDK submission. The `ai/` boundary and
  the manifest make this checkable before submission.
- **Provenance trailers.** The prohibition on `Co-Authored-By` / AI trailers stands. The dual
  `@author` tag, modification notice and manifest are the provenance markers.

---

## Consequential edits (to make on ratification)

1. **`AI_POLICY.md` header status block and §10 table.** Add a row:

   | 8 | **Zone T-U — AI-maintained upstream-derived tests (§4.2)** | **ADOPTED — in force**, pilot-capped at five tests (§4.2.10). Human-authored move; dual `@author`; manifest; modification notice; per-invariant mutation; shared infrastructure remains human |

   Add a separate line for the §4.2.6 IP acceptance (open until the Project Lead accepts it).

2. **`AI_POLICY.md` §11.** Add version 1.2 with the date and a one-sentence summary.

3. **`CLAUDE.md`.** The decision table row "Modifying an existing human-authored file (test or
   otherwise) — Prohibited" and the "Generate tests" row in "What Claude CANNOT Do" need a carve-out:
   *except a file a human has moved into `test/jdk/ai/` under §4.2, whose `@author` tag lists a model.*
   Without this edit the operative file still tells agents the edit is prohibited.

## Open decisions

| # | Decision | Default in this draft |
|---|---|---|
| a | Who performs the move | A human, in their own commit (§4.2.3) |
| b | Group for tests that do not yet pass | `tierAI_migrating`, non-gating (§4.2.9) |
| c | Provenance in a file tag versus the manifest | Manifest (§4.2.5) |
| d | Acceptance of residual IP risk for AI-modified files | Not yet accepted (§4.2.6) |
| e | Pilot size | Five tests, defect in the test's own code or policy fixture (§4.2.10) |
| f | Where the deny list lives | Committed beside each test, with a check that the final policy implies no entry (§4.2.7) |
| g | Multi-policy support in `SecurityPolicyWriter` | Not required; deny list is the file prefix (§4.2.7). A human may add it later |
