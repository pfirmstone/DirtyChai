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
 * @summary SymbolLookup.loaderLookup() must not demand
 *          NativeMemoryPermission "global-arena" from its caller.  For a
 *          caller on a built-in class loader, which is every ordinary
 *          class-path application, the factory binds its symbol segments to
 *          the global session, which is a lifetime tag that never leaves the
 *          lookup.  The caller never allocates from the global arena and is
 *          never handed it, so the check inside the factory is an internal
 *          mechanic, not an authority decision about the caller; the
 *          authority decision about a symbol is the per-library
 *          NativeInvocationPermission check in find().  If the factory checks
 *          "global-arena" on the caller's stack, every application that
 *          resolves a symbol through its own loader needs a permission for an
 *          operation it never performs, as does every JDK class that does the
 *          same.  Arena.global() called directly by the caller, the real
 *          authority decision, must stay denied.  Defends SECURITY_MODEL.md
 *          section 7, "Effective permissions are constrained by the active
 *          AccessControlContext and policy grants", and the placement rule of
 *          MERGE_SECURITY_ASSESSMENT_RUBRIC.md section 2: authority decisions
 *          stay on the live stack, and only the smallest local mechanic stops
 *          the walk.  SECURITY_MODEL.md has no invariant that names this
 *          property; the gap is reported, not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupLoaderLookupFactoryTest
 */

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AccessControlException;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * The withheld phase models an ordinary application that holds
 * NativeInvocationPermission and nothing else of the three memory
 * permissions: the policy denies NativeMemoryPermission "global-arena",
 * "address-memory-segment" and "reinterpret-memory-segment" to every domain
 * whose class loader is the application class loader, which is the test and
 * the jtreg harness frames and nothing in the JDK, and grants everything
 * else.  The granted phase grants everything, which stops the withheld phase
 * passing because a call fails for some unrelated reason.
 *
 * The library is loaded with System.load by the test class, so that
 * loaderLookup() on the application class loader finds it.  Classes whose
 * static initialisers perform a checked operation are initialised before the
 * security manager is installed.  Unlike the other SymbolLookup tests, the
 * lookup itself is built under the security manager here, because the factory
 * is the thing under test.
 *
 * Four checks.  In the withheld phase loaderLookup() must return, the
 * returned lookup must resolve the symbol, and Arena.global() called directly
 * must still be denied for "global-arena", which is what separates a real fix
 * from deleting the check.  In the granted phase the same factory and lookup
 * must work.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Mutants are copies of working-tree sources loaded with --patch-module over
 * the built JDK; the source tree was not modified.
 * <ol>
 * <li>M0: loaderLookup() calling Arena.global() for a built-in loader (the
 *     built image of 2026-12-09 15:01, and a --patch-module copy of the
 *     current sources with that call restored; Windows x64).
 *     OBSERVED: 2 of 4.  loaderLookup() throws AccessControlException for
 *     NativeMemoryPermission "global-arena", raised inside the factory while
 *     the caller's frames are on the stack, so the lookup cannot be
 *     resolved with.  The direct Arena.global() check and the granted phase
 *     pass.</li>
 * <li>M1: the working tree of 2026-12-09 17:45, with the factory using
 *     MemorySessionImpl.GLOBAL_SESSION.asArena() and no permission check.
 *     OBSERVED: 4 of 4.</li>
 * <li>M2: M0 with Arena.global() wrapped in doPrivileged.
 *     OBSERVED: 4 of 4.  This also passes; the test does not prescribe how
 *     the factory avoids the caller's check.</li>
 * <li>M3: M0 with the "global-arena" check deleted from Arena.global()
 *     itself, an over-broad fix that makes the factory pass by removing the
 *     authority decision.
 *     OBSERVED: 3 of 4.  "Arena.global() called directly is denied" FAILS,
 *     so the direct check is what separates a real fix from deleting the
 *     guard.</li>
 * </ol>
 * Linux x86_64 (image of 2026-11-16): stock image 2 of 4, the same two
 * failures as M0; with the M1 sources 4 of 4.  Not run: macOS.
 */
@SuppressWarnings("removal")
public class SymbolLookupLoaderLookupFactoryTest {

    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";

    static volatile boolean memoryWithheld;

    static final List<String> failures = new ArrayList<>();
    static final java.util.Set<String> failedChecks = new java.util.TreeSet<>();

    static void fail(String check, String message) {
        failedChecks.add(check);
        failures.add(check + ": " + message);
    }

    static boolean isApplicationDomain(ProtectionDomain domain) {
        return domain.getClassLoader() == ClassLoader.getSystemClassLoader();
    }

    static final class MemoryPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            if (memoryWithheld
                    && isApplicationDomain(domain)
                    && permission.getClass().getName().equals(MEMORY_PERMISSION)
                    && (permission.getName().equals("global-arena")
                        || permission.getName().equals("address-memory-segment")
                        || permission.getName().equals("reinterpret-memory-segment"))) {
                return false;
            }
            return true;
        }
    }

    static Path library() {
        List<String> candidates;
        if (System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win")) {
            String root = System.getenv("SystemRoot");
            if (root == null) root = "C:\\Windows";
            candidates = List.of(root + "\\System32\\winmm.dll");
        } else {
            candidates = List.of("/lib/x86_64-linux-gnu/libm.so.6", "/usr/lib/x86_64-linux-gnu/libm.so.6",
                "/lib64/libm.so.6", "/usr/lib64/libm.so.6", "/lib/aarch64-linux-gnu/libm.so.6");
        }
        for (String c : candidates) {
            if (Files.exists(Path.of(c))) return Path.of(c);
        }
        throw new RuntimeException("no library to look symbols up in, tried " + candidates
            + ": the test would pass vacuously");
    }

    static String librarySymbol() {
        return System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win") ? "timeGetTime" : "cos";
    }

    static void expectFactoryAndFind(String phase, String symbol) {
        String factoryCheck = phase + ", loaderLookup() returns";
        String findCheck = phase + ", the lookup resolves " + symbol;
        SymbolLookup lookup;
        try {
            lookup = SymbolLookup.loaderLookup();
        } catch (Throwable t) {
            fail(factoryCheck, "loaderLookup() threw: " + t);
            fail(findCheck, "there is no lookup to resolve with");
            return;
        }
        try {
            Optional<MemorySegment> found = lookup.find(symbol);
            if (found.isEmpty()) {
                fail(findCheck, "empty result");
            }
        } catch (Throwable t) {
            fail(findCheck, "find threw: " + t);
        }
    }

    public static void main(String[] args) throws Exception {
        Path lib = library();
        String symbol = librarySymbol();
        // loaded by the application class loader, so that loaderLookup() sees it
        System.load(lib.toString());

        // Warm-up with no security manager: the lookup must find the symbol,
        // or the checks below could pass vacuously.  Arena.global() is called
        // once so that its holder class is initialised before any check.
        SymbolLookup.loaderLookup().find(symbol).orElseThrow(
            () -> new RuntimeException(symbol + " not found through loaderLookup(): "
                + "the test would pass vacuously"));
        Arena.global();

        Policy.setPolicy(new MemoryPolicy());
        System.setSecurityManager(new SecurityManager());

        memoryWithheld = true;
        expectFactoryAndFind("withheld phase", symbol);
        String direct = "withheld phase, Arena.global() called directly is denied";
        try {
            Arena.global();
            fail(direct, "NOT denied");
        } catch (AccessControlException e) {
            Permission denied = e.getPermission();
            if (denied == null || !denied.getName().equals("global-arena")) {
                fail(direct, "denied for the wrong permission: " + denied);
            }
        } catch (Throwable other) {
            fail(direct, "wrong exception: " + other);
        }

        memoryWithheld = false;
        String granted = "granted phase, loaderLookup() resolves " + symbol;
        try {
            if (SymbolLookup.loaderLookup().find(symbol).isEmpty()) {
                fail(granted, "empty result");
            }
        } catch (Throwable t) {
            fail(granted, "should resolve: " + t);
        }

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((4 - failedChecks.size()) + " of 4 checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failedChecks.size() + " check(s) failed");
        }
    }
}
