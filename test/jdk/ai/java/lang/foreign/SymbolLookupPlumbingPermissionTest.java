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
 * @summary Looking up a symbol in a library the caller is already authorised
 *          to use must not also demand the raw-address permissions
 *          NativeMemoryPermission("address-memory-segment") and
 *          ("reinterpret-memory-segment") from the caller.  The lookup builds
 *          its result segment from an address it obtained itself, so those
 *          two checks inside the lookup are an internal mechanic, not an
 *          authority decision about the caller.  If the caller's stack is
 *          checked for them, every application that resolves a native symbol
 *          needs two permissions for operations it never performs, and the
 *          same happens to any JDK module that uses FFM.  The authority
 *          decisions themselves, MemorySegment.ofAddress and
 *          MemorySegment.reinterpret called directly by the caller, must stay
 *          denied.  Defends SECURITY_MODEL.md section 7, "Effective
 *          permissions are constrained by the active AccessControlContext
 *          and policy grants", and the placement rule of
 *          MERGE_SECURITY_ASSESSMENT_RUBRIC.md section 2: authority decisions
 *          stay on the live stack, and only the smallest local mechanic stops
 *          the walk.  SECURITY_MODEL.md has no invariant that names this
 *          property; the gap is reported, not worked around.
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupPlumbingPermissionTest
 */

import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;

/**
 * Two phases.  In the withheld phase the policy denies the two raw-address
 * permissions to every domain whose class loader is the application class
 * loader, which is the test and the jtreg harness frames and nothing in the
 * JDK, and grants everything else.  In the granted phase it grants
 * everything, which stops the withheld phase passing because a call fails
 * for some unrelated reason.
 *
 * Two kinds of check run in the withheld phase.  The hole-side checks call
 * MemorySegment.ofAddress and MemorySegment.reinterpret directly and must be
 * denied; they pass today and fail if a change widens the privilege so far
 * that caller-reachable raw-address operations stop being checked.  The
 * non-viral checks resolve a symbol through the default lookup and must
 * succeed; they fail today.  A change that fixes the non-viral checks by
 * elevating the whole lookup, rather than only the two internal operations,
 * is caught by the hole-side checks only if it also exposes a direct entry
 * point, so it is not a complete guard against over-broad elevation.
 *
 * Classes whose static initialisers perform a checked operation are
 * initialised before the security manager is installed.  Otherwise the first
 * denied stack would fail the initialiser and every later call would see
 * NoClassDefFoundError, which hides the property under test.  That hazard is
 * the one UnixSystem has; see UnixSystemCallerPermissionTest.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * See the OBSERVED notes below; a mutation marked "not run" has not been
 * applied and nothing is claimed for it.
 *
 * <ol>
 * <li>M0: baseline, unmodified built JDK image (Windows x64, built from
 *     trunk after the jdk-27+7 merge).
 *     OBSERVED: five of six checks pass.  The one FAIL is the withheld-phase
 *     non-viral check: defaultLookup().find("strlen") throws
 *     AccessControlException for NativeMemoryPermission
 *     "address-memory-segment", raised inside the lookup while the caller's
 *     frames are on the stack.  The two hole-side checks pass.</li>
 * <li>M1: policy-side flip.  The granted phase is the same call sequence with
 *     the two permissions granted.
 *     OBSERVED: all three granted-phase checks pass, so the withheld-phase
 *     failure comes from the withheld permission and not from the lookup or
 *     the environment.  No change to the JDK was made to obtain this.</li>
 * <li>M2: remove NativeMemoryPermission("address-memory-segment") from
 *     MemorySegment.ofAddress, in a copy of the working-tree source loaded
 *     with --patch-module over the built JDK; the source tree was not
 *     modified.
 *     OBSERVED: one check FAILS - "direct ofAddress denied".  The non-viral
 *     check then passes, which is expected: with the guard gone the lookup
 *     no longer needs the permission.  So the hole-side check is what
 *     separates a real fix from deleting the guard.</li>
 * <li>M3: remove NativeMemoryPermission("reinterpret-memory-segment") from
 *     AbstractMemorySegmentImpl.reinterpretInternal.  Expected: "direct
 *     reinterpret denied" fails.  Not run.</li>
 * </ol>
 */
@SuppressWarnings("removal")
public class SymbolLookupPlumbingPermissionTest {

    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";

    static volatile boolean rawAddressWithheld;

    static final List<String> failures = new ArrayList<>();

    static boolean isApplicationDomain(ProtectionDomain domain) {
        return domain.getClassLoader() == ClassLoader.getSystemClassLoader();
    }

    static final class RawAddressPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            if (rawAddressWithheld
                    && isApplicationDomain(domain)
                    && permission.getClass().getName().equals(MEMORY_PERMISSION)
                    && (permission.getName().equals("address-memory-segment")
                        || permission.getName().equals("reinterpret-memory-segment"))) {
                return false;
            }
            return true;
        }
    }

    record Case(String name, Callable<Object> call) { }

    static void expectDenied(Case c) {
        try {
            c.call().call();
            failures.add("withheld phase, NOT denied: " + c.name());
        } catch (SecurityException expected) {
            // authority decision still on the live stack
        } catch (Throwable other) {
            failures.add("withheld phase, wrong exception for " + c.name() + ": " + other);
        }
    }

    static void expectSucceeds(String phase, Case c) {
        try {
            Object result = c.call().call();
            if (result instanceof Optional<?> o && o.isEmpty()) {
                failures.add(phase + ", empty result: " + c.name());
            }
        } catch (Throwable t) {
            failures.add(phase + ", should succeed: " + c.name() + ": " + t);
        }
    }

    public static void main(String[] args) throws Exception {
        // Warm-up with no security manager: initialises every class whose
        // static initialiser would otherwise run on a denied stack, and
        // yields a native segment for the reinterpret check.
        SymbolLookup defaults = Linker.nativeLinker().defaultLookup();
        MemorySegment strlen = defaults.find("strlen").orElseThrow(
            () -> new RuntimeException("strlen not found: the test would pass vacuously"));
        MemorySegment.ofAddress(0L);
        strlen.reinterpret(8);

        Case direct = new Case("direct ofAddress denied",
            () -> MemorySegment.ofAddress(0L));
        Case directReinterpret = new Case("direct reinterpret denied",
            () -> strlen.reinterpret(8));
        Case lookup = new Case("defaultLookup().find(\"strlen\")",
            () -> Linker.nativeLinker().defaultLookup().find("strlen"));

        Policy.setPolicy(new RawAddressPolicy());
        System.setSecurityManager(new SecurityManager());

        rawAddressWithheld = true;
        expectDenied(direct);
        expectDenied(directReinterpret);
        expectSucceeds("withheld phase, non-viral", lookup);

        rawAddressWithheld = false;
        expectSucceeds("granted phase", lookup);
        expectSucceeds("granted phase", new Case("direct ofAddress allowed",
            () -> Optional.of(MemorySegment.ofAddress(0L))));
        expectSucceeds("granted phase", new Case("direct reinterpret allowed",
            () -> Optional.of(strlen.reinterpret(8))));

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((6 - failures.size()) + " of 6 checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }
}
