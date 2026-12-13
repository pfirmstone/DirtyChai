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
 * @summary A downcall that needs a temporary buffer from the linker must not
 *          make its caller hold NativeMemoryPermission "confined-arena",
 *          "auto-arena" or "reinterpret-memory-segment".  The buffer is the
 *          linker's own plumbing, built from sizes the call itself fixes, so
 *          those three checks are an internal mechanic, not an authority
 *          decision about the caller.  Without this, a policy generated from
 *          the calls a library makes grants it reinterpret-memory-segment,
 *          which lets it turn an address into memory of any size, for no
 *          reason but to call a function.  The direct entry points,
 *          Arena.ofConfined, Arena.ofAuto and MemorySegment.reinterpret
 *          called by the caller, must stay denied.  Each permission is
 *          withheld on its own, and the call is made twice, once on a thread
 *          that has already made a linker call and once on a thread new to
 *          the linker, because the linker keeps a buffer per thread and asks
 *          for "auto-arena" only when it makes one.  Defends
 *          SECURITY_MODEL.md section 7, "Effective permissions are
 *          constrained by the active AccessControlContext and policy
 *          grants", and the placement rule of
 *          MERGE_SECURITY_ASSESSMENT_RUBRIC.md section 2.  SECURITY_MODEL.md
 *          has no invariant that names this property; the gap is reported,
 *          not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED DowncallBufferPermissionNotViralTest
 */

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SegmentAllocator;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;

import static java.lang.foreign.ValueLayout.JAVA_DOUBLE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * The call is chosen because the linker must build a temporary buffer for it:
 * on Linux, ldiv returns a struct of two longs in two registers, which the
 * linker receives in a return buffer; on Windows, _cabs takes a 16 byte struct
 * by value, which the linker copies.  The test code checks the result, so a
 * call that did not run cannot pass.
 *
 * Each phase denies one permission to every domain whose class loader is the
 * application class loader, which is the test and the jtreg harness frames
 * and nothing in the JDK, and grants everything else.  A direct call of the
 * matching public method is the control: it shows the policy really withholds
 * the permission.  The first phase withholds nothing and repeats the call, so
 * a denial in a later phase cannot come from the call or the environment.
 *
 * Not covered: a buffer larger than the linker's per-thread stack, which takes
 * a different path through the same class, and an upcall that needs a scope,
 * which builds its arena in SharedUtils.newEmptyArena.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Variants are copies of the sources loaded with --patch-module over the built
 * JDK; the source tree was not modified.  Windows x64, image installed at
 * C:\Program Files\DirtyChai\jdk, 2026-12-12.
 * <ol>
 * <li>M0: unmodified image.  OBSERVED: 6 of 11.  Denied: "confined-arena" on
 *     both threads, "auto-arena" on the new thread only, and
 *     "reinterpret-memory-segment" on both.  The three controls and the
 *     nothing-withheld phase pass.</li>
 * <li>M1: BufferStack's three arena creations and its reinterpret call, and
 *     the arena of SharedUtils.newEmptyArena, each inside doPrivileged with an
 *     anonymous PrivilegedAction.  OBSERVED: 11 of 11.</li>
 * <li>M2: M0 with the three permission checks deleted from Arena.ofConfined,
 *     Arena.ofAuto and the reinterpret method.  OBSERVED: 8 of 11; the three
 *     controls report NOT denied and every downcall check passes, so the test
 *     separates a fix from deleting the guards.</li>
 * </ol>
 * Not run on Linux or macOS: the Linux call, ldiv, has not been tried.
 */
@SuppressWarnings({"removal", "restricted"})
public class DowncallBufferPermissionNotViralTest {

    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";

    static final boolean WINDOWS = System.getProperty("os.name").startsWith("Windows");

    static final StructLayout PAIR = MemoryLayout.structLayout(
            JAVA_LONG.withName("quot"), JAVA_LONG.withName("rem"));
    static final StructLayout COMPLEX = MemoryLayout.structLayout(
            JAVA_DOUBLE.withName("x"), JAVA_DOUBLE.withName("y"));

    /** The one permission denied to application code, or the empty string. */
    static volatile String withheld = "";

    static final List<String> failures = new ArrayList<>();
    static int checks;

    interface Call {
        Object call() throws Throwable;
    }

    static MethodHandle handle;
    static Arena shared;

    static final class WithholdingPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            String name = withheld;
            return !(!name.isEmpty()
                    && domain.getClassLoader() == ClassLoader.getSystemClassLoader()
                    && permission.getClass().getName().equals(MEMORY_PERMISSION)
                    && permission.getName().equals(name));
        }
    }

    static void expectDenied(String name, Call call) {
        checks++;
        try {
            call.call();
            failures.add("NOT denied: " + name);
        } catch (SecurityException e) {
            if (!String.valueOf(e.getMessage()).contains(withheld)) {
                failures.add("denied for another reason: " + name + ": " + e);
            }
        } catch (Throwable t) {
            failures.add("wrong exception: " + name + ": " + t);
        }
    }

    static void expectAllowed(String name, Call call) {
        checks++;
        try {
            call.call();
        } catch (Throwable t) {
            failures.add("should be allowed: " + name + ": " + t);
        }
    }

    /** Runs the call on a thread that has not used the linker, and rethrows what it threw. */
    static Object onNewThread(Call call) throws Throwable {
        Object[] result = new Object[1];
        Throwable[] thrown = new Throwable[1];
        Thread thread = new Thread(() -> {
            try {
                result[0] = call.call();
            } catch (Throwable t) {
                thrown[0] = t;
            }
        });
        thread.start();
        thread.join();
        if (thrown[0] != null) {
            throw thrown[0];
        }
        return result[0];
    }

    /** One call that needs a linker buffer; throws if the call did not give the right answer. */
    static Object callOnce() throws Throwable {
        if (WINDOWS) {
            MemorySegment z = shared.allocate(COMPLEX);
            z.set(JAVA_DOUBLE, 0, 3.0);
            z.set(JAVA_DOUBLE, 8, 4.0);
            double length = (double) handle.invokeExact(z);
            if (length != 5.0) {
                throw new AssertionError("_cabs(3+4i) returned " + length);
            }
        } else {
            MemorySegment r = (MemorySegment) handle.invokeExact((SegmentAllocator) shared, 7L, 2L);
            long quot = r.get(JAVA_LONG, 0);
            long rem = r.get(JAVA_LONG, 8);
            if (quot != 3 || rem != 1) {
                throw new AssertionError("ldiv(7, 2) returned " + quot + " remainder " + rem);
            }
        }
        return null;
    }

    public static void main(String[] args) throws Throwable {
        Linker linker = Linker.nativeLinker();
        shared = Arena.ofShared();
        MemorySegment symbol = linker.defaultLookup().find(WINDOWS ? "_cabs" : "ldiv")
                .orElseThrow(() -> new RuntimeException("symbol not found: the test would pass vacuously"));
        handle = WINDOWS
                ? linker.downcallHandle(symbol, FunctionDescriptor.of(JAVA_DOUBLE, COMPLEX))
                : linker.downcallHandle(symbol, FunctionDescriptor.of(PAIR, JAVA_LONG, JAVA_LONG));
        MemorySegment nativeSegment = shared.allocate(8);
        // One call before the security manager, so the linker's classes are
        // initialised and this thread already has its buffer.
        callOnce();

        Policy.setPolicy(new WithholdingPolicy());
        System.setSecurityManager(new SecurityManager());

        for (String phase : new String[] {"", "confined-arena", "auto-arena", "reinterpret-memory-segment"}) {
            withheld = phase;
            String label = phase.isEmpty() ? "nothing withheld" : "withheld " + phase;
            switch (phase) {
                case "confined-arena" -> expectDenied(label + ": control, Arena.ofConfined()", Arena::ofConfined);
                case "auto-arena" -> expectDenied(label + ": control, Arena.ofAuto()", Arena::ofAuto);
                case "reinterpret-memory-segment" ->
                        expectDenied(label + ": control, MemorySegment.reinterpret", () -> nativeSegment.reinterpret(8));
                default -> { }
            }
            expectAllowed(label + ": downcall on a thread that has made a linker call", DowncallBufferPermissionNotViralTest::callOnce);
            expectAllowed(label + ": downcall on a thread new to the linker",
                    () -> onNewThread(DowncallBufferPermissionNotViralTest::callOnce));
        }
        withheld = "";

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((checks - failures.size()) + " of " + checks + " checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }
}
