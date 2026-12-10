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
 * @summary Declaring a target layout on an address layout decides how much
 *          memory may be accessed through a pointer, the same decision that
 *          MemorySegment.reinterpret makes, so it must require the same
 *          NativeMemoryPermission "reinterpret-memory-segment".  Using a
 *          pointer layout that authorised code has already built, including
 *          linking a downcall with it, must not require that permission.
 *          Defends SECURITY_MODEL.md section 7, "Effective permissions are
 *          constrained by the active AccessControlContext and policy grants",
 *          and the placement rule of MERGE_SECURITY_ASSESSMENT_RUBRIC.md
 *          section 2.  SECURITY_MODEL.md has no invariant that names this
 *          property; the gap is reported, not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED AddressTargetLayoutPermissionTest
 */

import java.lang.foreign.AddressLayout;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * The withheld phase denies "reinterpret-memory-segment" to every domain whose
 * class loader is the application class loader, which is the test and the
 * jtreg harness frames and nothing in the JDK, and grants everything else.
 * A direct reinterpret is the control: it shows the policy really withholds
 * the permission.  The granted phase grants everything and repeats the calls,
 * so a withheld-phase denial cannot come from the environment.
 *
 * Not covered: Linker.upcallStub, which demands the permission from its caller
 * for a separate reason, and class initialisers that declare a target layout.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Variants are copies of the sources loaded with --patch-module over the built
 * JDK; the source tree was not modified.  Windows x64, image built 2026-12-10.
 * <ol>
 * <li>M0: unmodified image.  OBSERVED: 5 of 7; neither call to
 *     withTargetLayout is denied.</li>
 * <li>M1: the permission check in withTargetLayout only.  OBSERVED: 6 of 7;
 *     linking a downcall with an existing pointer layout is denied, because the
 *     linker rebuilds the layout while the caller is on the stack.</li>
 * <li>M2: M1 with doPrivileged around that rebuild in
 *     AbstractLinker.stripNames.  OBSERVED: 7 of 7.</li>
 * </ol>
 * Not run on Linux or macOS.
 */
@SuppressWarnings({"removal", "restricted"})
public class AddressTargetLayoutPermissionTest {

    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";
    static final String WITHHELD_NAME = "reinterpret-memory-segment";

    static volatile boolean withheld;

    static final List<String> failures = new ArrayList<>();
    static int checks;

    static final class WithholdingPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            return !(withheld
                    && domain.getClassLoader() == ClassLoader.getSystemClassLoader()
                    && permission.getClass().getName().equals(MEMORY_PERMISSION)
                    && permission.getName().equals(WITHHELD_NAME));
        }
    }

    static void expectDenied(String name, Callable<?> call) {
        checks++;
        try {
            call.call();
            failures.add("NOT denied: " + name);
        } catch (SecurityException e) {
            if (!String.valueOf(e.getMessage()).contains(WITHHELD_NAME)) {
                failures.add("denied for another reason: " + name + ": " + e);
            }
        } catch (Throwable t) {
            failures.add("wrong exception: " + name + ": " + t);
        }
    }

    static void expectAllowed(String name, Callable<?> call) {
        checks++;
        try {
            call.call();
        } catch (Throwable t) {
            failures.add("should be allowed: " + name + ": " + t);
        }
    }

    public static void main(String[] args) {
        Linker linker = Linker.nativeLinker();
        MemorySegment strlen = linker.defaultLookup().find("strlen")
                .orElseThrow(() -> new RuntimeException("strlen not found: the test would pass vacuously"));
        AddressLayout prebuilt = ADDRESS.withTargetLayout(MemoryLayout.sequenceLayout(16, JAVA_BYTE));
        MemorySegment segment = Arena.ofAuto().allocate(16).asSlice(0, 8);
        // Link once with a plain pointer, so the linker's own classes are
        // initialised before the security manager is installed.
        linker.downcallHandle(strlen, FunctionDescriptor.of(JAVA_LONG, ADDRESS));

        Policy.setPolicy(new WithholdingPolicy());
        System.setSecurityManager(new SecurityManager());

        withheld = true;
        expectDenied("control: reinterpret", () -> segment.reinterpret(16));
        expectDenied("declaring a target layout",
                () -> ADDRESS.withTargetLayout(JAVA_LONG));
        expectDenied("replacing the target of an existing pointer layout",
                () -> prebuilt.withTargetLayout(MemoryLayout.sequenceLayout(32, JAVA_BYTE)));
        expectAllowed("renaming an existing pointer layout",
                () -> prebuilt.withName("p"));
        expectAllowed("linking a downcall with an existing pointer layout",
                () -> linker.downcallHandle(strlen, FunctionDescriptor.of(JAVA_LONG, prebuilt)));

        withheld = false;
        expectAllowed("granted: declaring a target layout",
                () -> ADDRESS.withTargetLayout(JAVA_LONG));
        expectAllowed("granted: linking a downcall",
                () -> linker.downcallHandle(strlen, FunctionDescriptor.of(JAVA_LONG, prebuilt)));

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((checks - failures.size()) + " of " + checks + " checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }
}
