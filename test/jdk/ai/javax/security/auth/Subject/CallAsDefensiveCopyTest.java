/*
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.  This particular file is
 * subject to the "Classpath" exception as provided in the LICENSE file
 * that accompanied this code.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * version 2 for more details (a copy is included in the LICENSE file that
 * accompanied this code).
 *
 * You should have received a copy of the GNU General Public License version
 * 2 along with this work; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
 */

/**
 * @test
 * @summary Subject.callAs(Callable, UserSubject...) binds a private copy of
 *          the caller's array: writing to that array after the call has
 *          begun changes neither Subject.current() nor Subject.currentAll(),
 *          on the calling thread or on a virtual thread started inside the
 *          call.  The bound identity is the set of read-only UserSubjects
 *          the caller passed and that callAs checked; see SECURITY_MODEL.md
 *          section 10.1, "UserSubject, WorkerSubject, and callAs(...)"
 *          (current() returns subject[0], currentAll() the full set).  If
 *          the caller's array were bound, a later write would change the
 *          identity used for principal-scoped grants without any check.
 * @author Claude Opus 5.5 (claude-opus-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm CallAsDefensiveCopyTest
 */

import java.security.Principal;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import javax.security.auth.Subject;
import javax.security.auth.UserSubject;
import javax.security.auth.x500.X500Principal;

/**
 * Checks, in order:
 * <ol>
 * <li>"current after write": inside the action, store a different
 *     UserSubject into element 0 of the caller's array; Subject.current()
 *     must still return the original.</li>
 * <li>"currentAll after write": the same write leaves currentAll() equal to
 *     the original two Subjects, in order.</li>
 * <li>"virtual thread after write": a virtual thread constructed and started
 *     after the write sees the original Subject as current().</li>
 * <li>"non-read-only rejected": a UserSubject that is not read-only is
 *     refused with IllegalArgumentException and the action never runs.</li>
 * </ol>
 * Not tested: the race between the read-only check and the copy (a second
 * thread writing to the array while callAs runs).  It is not deterministic,
 * so a pass here would prove nothing about it.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Each mutation was applied to a copy of Subject.java (working tree
 * 2026-11-29, with the operator's callAs fix), compiled with the image's
 * javac, and run with -vmoption:--patch-module=java.base=<classes> against
 * build/windows-x86_64-server-release/images/jdk (jtreg, 2026-11-29).  The
 * unmutated copy, run the same way: all four checks PASS.
 * <ol>
 * <li>M1: delete {@code subject = subject.clone();}, so the caller's array
 *     is bound.
 *     EXPECTED: "current after write", "currentAll after write" and
 *     "virtual thread after write" fail.
 *     OBSERVED: exactly those three FAIL; "non-read-only rejected" PASS.</li>
 * <li>M2: delete the isReadOnly() check.
 *     EXPECTED: "non-read-only rejected" fails.
 *     OBSERVED: only "non-read-only rejected" FAIL (rejected=false,
 *     actionRan=true).</li>
 * </ol>
 */
public class CallAsDefensiveCopyTest {

    private static int failures;

    private static UserSubject user(String dn, boolean readOnly) {
        Set<Principal> principals = Set.of(new X500Principal(dn));
        return new UserSubject(readOnly, principals,
                Collections.emptySet(), Collections.emptySet());
    }

    private static void check(String name, boolean ok, String detail) {
        if (ok) {
            System.out.println(new StringBuilder("PASS ").append(name));
        } else {
            failures++;
            System.out.println(new StringBuilder("FAIL ").append(name)
                    .append(": ").append(detail));
        }
    }

    public static void main(String[] args) throws Exception {
        UserSubject alice = user("CN=alice", true);
        UserSubject bob = user("CN=bob", true);
        UserSubject mallory = user("CN=mallory", true);

        UserSubject[] callers = { alice, bob };
        AtomicReference<Subject> current = new AtomicReference<>();
        AtomicReference<List<Subject>> all = new AtomicReference<>();
        AtomicReference<Subject> inVirtual = new AtomicReference<>();

        Subject.callAs(() -> {
            callers[0] = mallory;
            current.set(Subject.current());
            all.set(Arrays.asList(Subject.currentAll()));
            Thread vt = Thread.ofVirtual().start(
                    () -> inVirtual.set(Subject.current()));
            vt.join();
            return null;
        }, callers);

        check("current after write", current.get() == alice,
                new StringBuilder("current() = ").append(current.get()).toString());
        check("currentAll after write",
                all.get() != null && all.get().size() == 2
                        && all.get().get(0) == alice && all.get().get(1) == bob,
                new StringBuilder("currentAll() = ").append(all.get()).toString());
        check("virtual thread after write", inVirtual.get() == alice,
                new StringBuilder("current() in virtual thread = ")
                        .append(inVirtual.get()).toString());

        boolean[] ran = { false };
        boolean rejected = false;
        try {
            Subject.callAs(() -> { ran[0] = true; return null; },
                    alice, user("CN=writable", false));
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check("non-read-only rejected", rejected && !ran[0],
                new StringBuilder("rejected=").append(rejected)
                        .append(" actionRan=").append(ran[0]).toString());

        if (failures > 0) {
            throw new RuntimeException(new StringBuilder().append(failures)
                    .append(" check(s) failed").toString());
        }
    }
}
