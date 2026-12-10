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
 * @summary The first caller to touch the default symbol lookup must not decide
 *          what every later caller gets.  The lookup is built once, in a
 *          static initialiser, on the stack of whoever touches it first.  If
 *          that caller lacks a permission the initialiser needs, the lookup
 *          must not be disabled or left uninitialisable for the life of the
 *          JVM: the first caller must be denied by the per-symbol
 *          NativeInvocationPermission check in find(), on its own stack, and
 *          a later caller that holds the permission must still resolve
 *          symbols.  A swallowed SecurityException turns a caller's missing
 *          permission into a JVM-wide denial of service, and a rethrown one
 *          turns it into an ExceptionInInitializerError followed by
 *          NoClassDefFoundError for everyone.  Defends SECURITY_MODEL.md
 *          section 7, "Effective permissions are constrained by the active
 *          AccessControlContext and policy grants", and the fail-secure rule
 *          that a security failure must not be swallowed (CLAUDE.md HC-2).
 *          SECURITY_MODEL.md has no invariant that names class-initialisation
 *          order; the gap is reported, not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupFirstTouchTest invocation
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupFirstTouchTest both
 */

import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.security.AccessControlException;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Two runs, each in its own JVM so that the first touch is the first touch.
 * Before the security manager is installed the Linker, and the
 * MemorySegment interface whose initialiser performs its own checked
 * ofAddress, are initialised, so the only class initialiser left on the
 * denied stack is the default lookup's.
 *
 * Run "invocation": the withheld phase denies NativeInvocationPermission, every
 * name, to every domain whose class loader is the application class loader,
 * which is the test and the jtreg harness frames and nothing in the JDK.
 * Run "both": the withheld phase also denies NativeMemoryPermission
 * "address-memory-segment" and "reinterpret-memory-segment".  In both runs
 * the first thing the test does under the security manager is touch the
 * default lookup, then resolve a symbol.
 *
 * Two checks per run.  First, in the withheld phase defaultLookup() must
 * return, and find("strlen") must throw an AccessControlException for a
 * NativeInvocationPermission: the denial of this caller, made on this
 * caller's stack at find() time.  An empty result means the first touch
 * disabled the lookup; an exception from defaultLookup() itself means the
 * initialiser ran the caller's check; a segment means nothing denied the
 * caller.  Second, in the granted phase the same lookup must resolve strlen.
 *
 * On Linux the lookup's initialiser makes no checked call, so both runs are
 * expected to pass there today; they are a control that the checks are not
 * simply failing everywhere.  The defect is Windows only.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Mutants are copies of working-tree sources loaded with --patch-module over
 * the built JDK; the source tree was not modified.
 * <ol>
 * <li>M0: the sources at HEAD c4cce7f48fa, where makeSystemLookup catches
 *     Throwable and returns the empty fallback lookup (Windows x64).
 *     OBSERVED: both runs 0 of 2.  The first touch under the security
 *     manager returns, find("strlen") returns EMPTY instead of being denied,
 *     and the granted phase is still EMPTY: the lookup is disabled for the
 *     life of the JVM.  jtreg stops after the first failing @run, so the
 *     "both" run was executed directly and gave the same result.</li>
 * <li>M1: the working tree of 2026-12-09 15:00, where makeSystemLookup runs
 *     its body in doPrivileged, with the site-3 and site-4 wraps and the
 *     funcs fix.
 *     OBSERVED, built image and a --patch-module copy of the same sources:
 *     both runs 2 of 2.</li>
 * <li>M2: M1 with the doPrivileged wrapper removed, so the initialiser runs
 *     the first caller's check and rethrows SecurityException.
 *     OBSERVED: both runs 0 of 2.  defaultLookup() throws
 *     ExceptionInInitializerError on the first touch, and the granted phase
 *     then gets NoClassDefFoundError.  So the test rejects the rethrow
 *     "fix" as well as the swallow.</li>
 * </ol>
 * Linux x86_64 (image of 2026-11-16), stock and with the M1 sources: 2 of 2 in
 * both runs, as expected, because the lookup's initialiser makes no checked
 * call there.  Not run: macOS.
 */
@SuppressWarnings("removal")
public class SymbolLookupFirstTouchTest {

    static final String INVOCATION_PERMISSION =
        "au.zeus.jdk.authorization.guards.NativeInvocationPermission";
    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";

    static volatile boolean invocationWithheld;
    static volatile boolean rawAddressWithheld;

    static final List<String> failures = new ArrayList<>();

    static boolean isApplicationDomain(ProtectionDomain domain) {
        return domain.getClassLoader() == ClassLoader.getSystemClassLoader();
    }

    static final class WithholdingPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            if (!isApplicationDomain(domain)) return true;
            String type = permission.getClass().getName();
            if (invocationWithheld && type.equals(INVOCATION_PERMISSION)) return false;
            if (rawAddressWithheld
                    && type.equals(MEMORY_PERMISSION)
                    && (permission.getName().equals("address-memory-segment")
                        || permission.getName().equals("reinterpret-memory-segment"))) {
                return false;
            }
            return true;
        }
    }

    public static void main(String[] args) throws Exception {
        String mode = args[0];
        boolean both = mode.equals("both");

        Linker linker = Linker.nativeLinker();
        MemorySegment.NULL.address();

        Policy.setPolicy(new WithholdingPolicy());
        System.setSecurityManager(new SecurityManager());

        invocationWithheld = true;
        rawAddressWithheld = both;
        String first = "withheld phase, first touch";
        SymbolLookup lookup = null;
        try {
            lookup = linker.defaultLookup();
        } catch (Throwable t) {
            failures.add(first + ": defaultLookup() itself threw, so the initialiser ran the caller's check: " + t);
        }
        if (lookup != null) {
            try {
                Optional<MemorySegment> found = lookup.find("strlen");
                if (found.isEmpty()) {
                    failures.add(first + ": find(\"strlen\") returned empty: the first touch disabled the lookup");
                } else {
                    failures.add(first + ": find(\"strlen\") was NOT denied and returned " + found.get());
                }
            } catch (AccessControlException e) {
                Permission denied = e.getPermission();
                if (denied == null || !denied.getClass().getName().equals(INVOCATION_PERMISSION)) {
                    failures.add(first + ": denied for the wrong permission: " + denied);
                }
            } catch (Throwable other) {
                failures.add(first + ": wrong exception from find(\"strlen\"): " + other);
            }
        }

        invocationWithheld = false;
        rawAddressWithheld = false;
        String later = "granted phase, after the first touch";
        try {
            Optional<MemorySegment> found = linker.defaultLookup().find("strlen");
            if (found.isEmpty()) {
                failures.add(later + ": find(\"strlen\") returned empty: the lookup stayed disabled");
            }
        } catch (Throwable t) {
            failures.add(later + ": find(\"strlen\") should resolve: " + t);
        }

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        long failed = failures.stream().map(s -> s.startsWith("withheld") ? 1 : 2).distinct().count();
        System.out.println(mode + ": " + (2 - failed) + " of 2 checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failed + " check(s) failed");
        }
    }
}
