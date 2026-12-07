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
 * @summary How a Subject.callAs user Subject reaches threads created inside
 *          the call.  Virtual threads carry it as their current Subject, for
 *          the life of their task; platform threads do not, except a
 *          platform thread forked in a StructuredTaskScope, which sees it
 *          for the life of the scope.  A one-off thread's inherited
 *          AccessControlContext never holds the user's principals, so no
 *          platform thread keeps them after the call; neither does a
 *          platform ThreadFactory created inside the call, because inherited
 *          principals would surprise developers (a worker that wants the
 *          user runs its task in its own Subject.callAs; SECURITY_MODEL.md
 *          sections 10.3 and 11.6.1).  A virtual ThreadFactory does not
 *          either, because each virtual thread takes the submitter's
 *          Subject.  Subject.doAs captures a code-only
 *          caller context, so the enclosing user's principals do not reach
 *          it (section 10.2).  Rules stated by the project lead 2026-11-29;
 *          the StructuredTaskScope platform fork is ruling RL-DIRTYCHAI-0023.
 * @author Claude Opus 5.5 (claude-opus-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @enablePreview
 * @modules java.base/java.lang:open java.base/java.security:open
 * @run main/othervm SubjectThreadPropagationTest
 */

import java.lang.reflect.Field;
import java.security.AccessControlContext;
import java.security.AccessController;
import java.security.Principal;
import java.security.PrivilegedAction;
import java.security.ProtectionDomain;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.StructuredTaskScope;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicReference;
import javax.security.auth.Subject;
import javax.security.auth.UserSubject;
import javax.security.auth.x500.X500Principal;

/**
 * Checks (names as printed):
 * <ol>
 * <li>"virtual current": a virtual thread started inside callAs(U) sees U.</li>
 * <li>"virtual outlives call": a virtual thread started inside callAs(U)
 *     and asked only after callAs has returned still sees U.</li>
 * <li>"platform current": a platform thread started inside callAs(U) sees
 *     no Subject (new Thread and Thread.ofPlatform().start()).</li>
 * <li>"per-task executor": a task submitted inside callAs(U) to a
 *     newVirtualThreadPerTaskExecutor created outside any call sees U.</li>
 * <li>"scope platform fork": a StructuredTaskScope fork on a platform
 *     thread factory, inside callAs(U), sees U.</li>
 * <li>"one-off platform context", "builder platform context", "virtual
 *     context", "startVirtualThread context", "virtual factory context": the
 *     inherited AccessControlContext of each such thread created inside
 *     callAs(U) holds no domain carrying U's principal.</li>
 * <li>"platform factory context": the inherited AccessControlContext of a
 *     worker made, outside any call, by Thread.ofPlatform().factory()
 *     created inside callAs(U) holds no domain carrying U's principal (project
 *     lead ruling 2026-12-06; this reverses the 2026-11-29 rule that the
 *     platform factory is the one path that stores them).</li>
 * <li>"doAs caller context": inside Subject.doAs(S) nested in callAs(U),
 *     getContext() has no domain carrying U's principal.</li>
 * </ol>
 * The context checks read Thread.inheritedAccessControlContext and
 * AccessControlContext.context by reflection; there is no public accessor.
 * They inspect threads that have not yet run (or read the field from inside
 * the running thread), because a thread clears the field when it
 * terminates; a null context fails the check rather than passing it.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Each mutation is applied to a copy of the operator's working tree
 * (2026-11-29: Thread.java, ThreadBuilders.java, AccessController.java,
 * Subject.java).
 * Run 2026-11-29 with jtreg against
 * build/windows-x86_64-server-release/images/jdk, with the variant's classes
 * compiled by the image's javac and supplied by
 * -vmoption:--patch-module=java.base=<classes>.  Unmutated working tree:
 * every check PASS.
 * An earlier version of this test read the contexts of threads that had
 * already terminated, so M1 passed vacuously; that was fixed before the
 * results below were recorded.
 * <ol>
 * <li>M1: Thread.java one-off platform constructor captures with
 *     AccessController.getContext() instead of getStackContext().
 *     EXPECTED: "one-off platform context" fails.
 *     OBSERVED: only that check FAIL ("carries U").</li>
 * <li>M2: ThreadBuilders platform factory() captures with getContext().
 *     EXPECTED: "platform factory context" fails.
 *     OBSERVED (2026-12-06, see revision below): only that check FAIL
 *     ("carries U").  Before the revision the test required the opposite
 *     and M2 was the capture with getStackContext().</li>
 * <li>M3: Subject.doAs captures with getContext().
 *     EXPECTED: "doAs caller context" fails.
 *     OBSERVED: only that check FAIL ("carries U").</li>
 * <li>M4: Thread virtual constructor snapshots no Subject
 *     (scopedSubject = new Subject[0]).
 *     EXPECTED: "virtual current", "virtual outlives call" and "per-task
 *     executor" fail.
 *     OBSERVED: exactly those three FAIL (each saw null).</li>
 * <li>M5: ThreadBuilders platform unstarted() captures with getContext().
 *     OBSERVED: only "builder platform context" FAIL.</li>
 * <li>M6: ThreadBuilders virtual unstarted() captures with getContext().
 *     OBSERVED: only "virtual context" FAIL.</li>
 * <li>M7: Thread.startVirtualThread captures with getContext().
 *     OBSERVED: only "startVirtualThread context" FAIL.</li>
 * <li>M8: ThreadBuilders virtual factory() captures with getContext().
 *     OBSERVED: only "virtual factory context" FAIL.</li>
 * </ol>
 *
 * <h2>Revision of 2026-12-06: platform factory</h2>
 * OBSERVED, DirtyChai windows-x86_64 build, jtreg, 2026-12-06 13:56 AEST:
 * "platform factory context" FAIL ("does not carry U") with every other check
 * PASS.  The source had moved to getStackContext() in the factory (#241) and
 * the project lead confirmed that is intended: a platform worker that inherits
 * its creator's principals would surprise developers, and a developer who
 * wants the user runs the worker's task in Subject.callAs.  The check now
 * requires that the factory's workers do not carry U.
 */
public class SubjectThreadPropagationTest {

    private static final X500Principal U_PRINCIPAL = new X500Principal("CN=alice");
    private static int failures;

    private static UserSubject alice() {
        return new UserSubject(true, Set.of(U_PRINCIPAL),
                Collections.emptySet(), Collections.emptySet());
    }

    private static void check(String name, boolean ok, Object detail) {
        if (ok) {
            System.out.println(new StringBuilder("PASS ").append(name));
        } else {
            failures++;
            System.out.println(new StringBuilder("FAIL ").append(name)
                    .append(": ").append(detail));
        }
    }

    private static Field field(Class<?> c, String name) throws Exception {
        Field f = c.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    private static AccessControlContext inherited(Thread t) throws Exception {
        return (AccessControlContext)
                field(Thread.class, "inheritedAccessControlContext").get(t);
    }

    /**
     * True if any domain of acc lists U's principal.  A null context is not
     * evidence of anything (a thread clears its inherited context when it
     * terminates), so it fails the check instead of passing it.
     */
    private static boolean carriesU(AccessControlContext acc) throws Exception {
        if (acc == null) throw new IllegalStateException("no inherited context to inspect");
        ProtectionDomain[] pds = (ProtectionDomain[])
                field(AccessControlContext.class, "context").get(acc);
        if (pds == null) return false;
        for (ProtectionDomain pd : pds) {
            if (pd == null) continue;
            for (Principal p : pd.getPrincipals()) {
                if (U_PRINCIPAL.equals(p)) return true;
            }
        }
        return false;
    }

    /** Sanity: getContext() inside callAs(U) does fold U, or the context checks prove nothing. */
    private static boolean foldVisible(UserSubject u) throws Exception {
        AtomicReference<AccessControlContext> acc = new AtomicReference<>();
        Subject.callAs(() -> { acc.set(AccessController.getContext()); return null; }, u);
        return carriesU(acc.get());
    }

    public static void main(String[] args) throws Exception {
        UserSubject u = alice();

        boolean fold = foldVisible(u);
        check("fold visible (precondition)", fold,
                "getContext() inside callAs carries no domain with the user principal");

        // 1, 3: current Subject on threads started inside the call.
        AtomicReference<Subject> inVirtual = new AtomicReference<>();
        AtomicReference<Subject> inNewThread = new AtomicReference<>(alice());
        AtomicReference<Subject> inBuilderThread = new AtomicReference<>(alice());
        AtomicReference<Thread> oneOff = new AtomicReference<>();
        AtomicReference<Thread> builderPlatform = new AtomicReference<>();
        AtomicReference<Thread> virtualBuilt = new AtomicReference<>();
        AtomicReference<AccessControlContext> startedContext = new AtomicReference<>();
        AtomicReference<ThreadFactory> platformFactory = new AtomicReference<>();
        AtomicReference<ThreadFactory> virtualFactory = new AtomicReference<>();

        // 2: a virtual thread that is asked only after callAs has returned.
        CountDownLatch callReturned = new CountDownLatch(1);
        AtomicReference<Subject> afterReturn = new AtomicReference<>();
        AtomicReference<Thread> lateVirtual = new AtomicReference<>();

        Subject.callAs(() -> {
            Thread v = Thread.ofVirtual().start(() -> inVirtual.set(Subject.current()));
            v.join();

            Thread p = new Thread(() -> inNewThread.set(Subject.current()));
            p.start();
            p.join();

            Thread b = Thread.ofPlatform().start(() -> inBuilderThread.set(Subject.current()));
            b.join();

            // Contexts are captured at construction; inspect them on threads
            // that have not run, because a terminated thread clears its own.
            oneOff.set(new Thread(() -> { }));
            builderPlatform.set(Thread.ofPlatform().unstarted(() -> { }));
            virtualBuilt.set(Thread.ofVirtual().unstarted(() -> { }));
            Thread.startVirtualThread(() -> {
                try {
                    startedContext.set(inherited(Thread.currentThread()));
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            }).join();
            platformFactory.set(Thread.ofPlatform().factory());
            virtualFactory.set(Thread.ofVirtual().factory());

            lateVirtual.set(Thread.ofVirtual().start(() -> {
                try {
                    callReturned.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                afterReturn.set(Subject.current());
            }));
            return null;
        }, u);
        callReturned.countDown();
        lateVirtual.get().join();

        check("virtual current", inVirtual.get() == u, inVirtual.get());
        check("virtual outlives call", afterReturn.get() == u, afterReturn.get());
        check("platform current (new Thread)", inNewThread.get() == null, inNewThread.get());
        check("platform current (ofPlatform)", inBuilderThread.get() == null, inBuilderThread.get());

        // 4: per-task executor created outside, task submitted inside.
        AtomicReference<Subject> inTask = new AtomicReference<>();
        try (ExecutorService ex = Executors.newVirtualThreadPerTaskExecutor()) {
            Subject.callAs(() -> {
                ex.submit(() -> inTask.set(Subject.current())).get();
                return null;
            }, u);
        }
        check("per-task executor", inTask.get() == u, inTask.get());

        // 5: StructuredTaskScope fork on platform threads.
        AtomicReference<Subject> inFork = new AtomicReference<>();
        Subject.callAs(() -> {
            try (var scope = StructuredTaskScope.open(
                    StructuredTaskScope.Joiner.awaitAll(),
                    cf -> cf.withThreadFactory(Thread.ofPlatform().factory()))) {
                scope.fork(() -> { inFork.set(Subject.current()); return null; });
                scope.join();
            }
            return null;
        }, u);
        check("scope platform fork", inFork.get() == u, inFork.get());

        // 6, 7: inherited contexts.
        check("one-off platform context", !carriesU(inherited(oneOff.get())), "carries U");
        check("builder platform context", !carriesU(inherited(builderPlatform.get())), "carries U");
        check("virtual context", !carriesU(inherited(virtualBuilt.get())), "carries U");
        check("startVirtualThread context", !carriesU(startedContext.get()), "carries U");
        check("virtual factory context",
                !carriesU(inherited(virtualFactory.get().newThread(() -> { }))), "carries U");
        check("platform factory context",
                !carriesU(inherited(platformFactory.get().newThread(() -> { }))), "carries U");

        // 8: doAs nested in callAs captures a code-only caller context.
        Subject service = new Subject(true, Set.of(new X500Principal("CN=service")),
                Collections.emptySet(), Collections.emptySet());
        AtomicReference<AccessControlContext> inDoAs = new AtomicReference<>();
        Subject.callAs(() -> {
            @SuppressWarnings("removal")
            Object unused = Subject.doAs(service, (PrivilegedAction<Object>) () -> {
                inDoAs.set(AccessController.getContext());
                return null;
            });
            return null;
        }, u);
        check("doAs caller context", !carriesU(inDoAs.get()), "carries U");

        if (failures > 0) {
            throw new RuntimeException(new StringBuilder().append(failures)
                    .append(" check(s) failed").toString());
        }
    }
}
