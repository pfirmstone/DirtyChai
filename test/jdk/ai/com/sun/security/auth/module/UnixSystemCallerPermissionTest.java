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
 * @summary Importing the process's Unix identity through UnixSystem must not
 *          require native-access permissions from the code that calls it,
 *          and a denied first caller must not leave the class unusable for
 *          later authorised callers.  Since the FFM rewrite (upstream
 *          8277489) UnixSystem needs NativeInvocationPermission("native-linker"),
 *          NativeMemoryPermission("confined-arena") and
 *          ("reinterpret-memory-segment") and a library permission for each
 *          symbol it resolves, all taken from the caller's stack because
 *          nothing is privileged, and most of them in static initialisers.
 *          Reading the process's own uid is an internal mechanic of
 *          UnixLoginModule; the authority decision belongs to the login
 *          context, which checks AuthPermission("createLoginContext.*").  The
 *          native entry points themselves, Linker.nativeLinker and
 *          Arena.ofConfined called directly by the caller, must stay denied.
 *          Defends SECURITY_MODEL.md section 7, "Effective permissions are
 *          constrained by the active AccessControlContext and policy
 *          grants", section 15 invariant 5, fail-secure on validation
 *          failure, and MERGE_SECURITY_ASSESSMENT_RUBRIC.md sections 2 and 5
 *          (bootstrap of trusted classes with an untrusted domain on the
 *          stack).  SECURITY_MODEL.md has no invariant that names the
 *          non-viral property; the gap is reported, not worked around.
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @requires os.family != "windows"
 * @modules jdk.security.auth
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED UnixSystemCallerPermissionTest
 */

import com.sun.security.auth.module.UnixSystem;
import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * Two phases, in an order that matters.  UnixSystem initialises once per
 * JVM, so the first construction decides everything after it.
 *
 * In the denied phase the policy withholds every native permission from the
 * application domain, which is the test and the jtreg harness frames, and
 * grants everything else, including to jdk.security.auth and java.base.  The
 * construction must succeed.  In the granted phase the policy grants
 * everything and the construction must succeed again; if the denied phase
 * failed inside a static initialiser this second construction fails with
 * NoClassDefFoundError, which the check reports under its own name so the
 * poisoning is distinguishable from the first failure.
 *
 * The hole-side checks run in the denied phase, before the first
 * construction, and call Linker.nativeLinker and Arena.ofConfined directly.
 * They must be denied, so a fix that removes the requirement from callers by
 * weakening the public native entry points fails them.  They touch neither
 * UnixSystem nor its initialisers.
 *
 * Not covered: the permission for each library symbol, which depends on the
 * library names the default lookup reports on the platform; and the
 * AuthPermission check of the login context, which this test does not enter.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Run on Linux x86_64 against a built image that predates the jdk-27+7
 * merge, with the class under test compiled from the working tree and loaded
 * with --patch-module jdk.security.auth plus --add-exports
 * java.base/jdk.internal.util=jdk.security.auth.  The image's own UnixSystem
 * is the old JNI one, so the upstream FFM version is also patched in.  The
 * source tree was not modified.  Not run on a full rebuild, and not on macOS.
 *
 * <ol>
 * <li>M0: UnixSystem as merged from upstream 8277489 (FFM, nothing
 *     privileged).
 *     OBSERVED: two checks FAIL - the first construction throws
 *     ExceptionInInitializerError whose root cause is AccessControlException
 *     for NativeInvocationPermission "native-linker", and the construction
 *     after it throws NoClassDefFoundError, "Could not initialize class
 *     UnixSystem".  The two hole-side checks pass.</li>
 * <li>M1: the working-tree UnixSystem, FFM setup in nested class N and one
 *     doPrivileged around new N().
 *     OBSERVED: four of four checks pass.</li>
 * <li>M2: M1 with the doPrivileged removed, the same call made directly.
 *     OBSERVED: two checks FAIL - the first construction, with the same
 *     root cause as M0, and the construction after it, now
 *     NoClassDefFoundError for UnixSystem$N.  So the privileged block is what
 *     the test depends on.</li>
 * </ol>
 */
@SuppressWarnings("removal")
public class UnixSystemCallerPermissionTest {

    static volatile boolean nativeWithheld;

    static final List<String> failures = new ArrayList<>();

    static boolean isApplicationDomain(ProtectionDomain domain) {
        return domain.getClassLoader() == ClassLoader.getSystemClassLoader();
    }

    static final class NativePolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            if (nativeWithheld
                    && isApplicationDomain(domain)
                    && (permission.getClass().getName().equals(
                            "au.zeus.jdk.authorization.guards.NativeInvocationPermission")
                        || permission.getClass().getName().equals(
                            "au.zeus.jdk.authorization.guards.NativeMemoryPermission"))) {
                return false;
            }
            return true;
        }
    }

    record Case(String name, Callable<Object> call) { }

    static void expectDenied(Case c) {
        try {
            c.call().call();
            failures.add("denied phase, NOT denied: " + c.name());
        } catch (SecurityException expected) {
            // the public native entry point is still an authority decision
        } catch (Throwable other) {
            failures.add("denied phase, wrong exception for " + c.name() + ": " + other);
        }
    }

    static void expectIdentity(String check) {
        try {
            UnixSystem us = new UnixSystem();
            if (us.getUsername() == null || us.getUsername().isEmpty()) {
                failures.add(check + ": empty username");
            }
        } catch (Throwable t) {
            Throwable root = t;
            while (root.getCause() != null) {
                root = root.getCause();
            }
            failures.add(check + ": " + t + " (root cause " + root + ")");
        }
    }

    public static void main(String[] args) throws Exception {
        Policy.setPolicy(new NativePolicy());
        System.setSecurityManager(new SecurityManager());

        nativeWithheld = true;
        expectDenied(new Case("direct Linker.nativeLinker()", Linker::nativeLinker));
        expectDenied(new Case("direct Arena.ofConfined()", Arena::ofConfined));
        expectIdentity("denied phase, first construction of UnixSystem");

        nativeWithheld = false;
        expectIdentity("granted phase, construction after a denied first caller");

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((4 - failures.size()) + " of 4 checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }
}
