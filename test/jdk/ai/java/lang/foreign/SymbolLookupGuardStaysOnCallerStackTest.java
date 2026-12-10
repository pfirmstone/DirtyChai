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
 * @summary SymbolLookup.find must check NativeInvocationPermission for the
 *          library against the CALLER's stack, in all three lookups
 *          (loaderLookup, libraryLookup and the default lookup).  A caller
 *          that lacks the permission must be denied by that permission, not
 *          by some other check and not by luck.  The two raw-address checks
 *          inside the lookup are plumbing and may be elevated; this check is
 *          the authority decision about the caller and must not be.  A change
 *          that makes the lookup stop passing the caller's address-memory
 *          permissions by wrapping too much in doPrivileged, for example the
 *          NativeInvocationPermission check itself or the whole lookup lambda,
 *          would let any caller resolve any symbol in any library that a
 *          trusted party has opened.  Defends SECURITY_MODEL.md section 7,
 *          "Effective permissions are constrained by the active
 *          AccessControlContext and policy grants", and the placement rule of
 *          MERGE_SECURITY_ASSESSMENT_RUBRIC.md section 2: authority decisions
 *          stay on the live stack and only the smallest local mechanic stops
 *          the walk.  SECURITY_MODEL.md has no invariant that names the
 *          per-library check; the gap is reported, not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupGuardStaysOnCallerStackTest
 */

import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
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
 * Two phases.  In the withheld phase the policy denies
 * NativeInvocationPermission, every name, to every domain whose class loader
 * is the application class loader, which is the test and the jtreg harness
 * frames and nothing in the JDK, and grants everything else.  Every lookup
 * must then throw an AccessControlException whose permission is a
 * NativeInvocationPermission naming the library.  In the granted phase the
 * policy grants everything and every lookup must resolve its symbol, which
 * stops the withheld phase passing because a lookup fails for an unrelated
 * reason.
 *
 * On Windows there is a fourth lookup, printf through the default lookup.  The
 * C runtime library does not export it, so SystemLookup resolves it from a
 * fallback table by a separate code path.  It must be denied by the same
 * NativeInvocationPermission, naming ucrtbase, as a symbol that the library
 * does export; otherwise a caller with no permission for any library still
 * obtains a function pointer into the C runtime.
 *
 * All three lookups are built, and each symbol is resolved once, before the
 * security manager is installed.  Only find() runs under the security
 * manager.  Factory-time checks are therefore not exercised here; see
 * SymbolLookupRawAddressNotViralTest for the raw-address permissions and the
 * first-touch case.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Mutants are copies of the working-tree sources loaded with --patch-module
 * over the built JDK; the source tree was not modified.  "Wrap" means the
 * proposed change for M27+7-003: doPrivileged around only the ofAddress and
 * reinterpret calls, after the NativeInvocationPermission check.
 * <ol>
 * <li>M0: unmodified built image (Windows x64, 2026-12-08 build).
 *     OBSERVED: six of six checks pass.  This test guards against an
 *     over-broad fix; it is expected to pass today.</li>
 * <li>M1: the proposed wrap at all four sites (loaderLookup, libraryLookup,
 *     SystemLookup.lookup, and the Windows reinterpret in the SystemLookup
 *     initialiser).
 *     OBSERVED: six of six checks pass.  The wrap is accepted.</li>
 * <li>G1 to G3: M1, with the NativeInvocationPermission check moved INSIDE
 *     the privileged action at one site at a time: G1 loaderLookup, G2
 *     libraryLookup, G3 the default lookup.
 *     OBSERVED: each fails exactly one check, "withheld phase, NOT denied",
 *     for the lookup that was mutated; the other five pass.  So each of the
 *     three withheld-phase checks is load-bearing for its own site.</li>
 * <li>The Windows printf lookup, added 2026-12-10, against the image built
 *     that day and --patch-module copies of its SystemLookup.  As built, and
 *     with the library name computed once in the initialiser: 8 of 8.  P1,
 *     the fallback path's check removed, and P2, that check moved inside a
 *     privileged action: each 7 of 8, "withheld phase, NOT denied" for
 *     printf.</li>
 * </ol>
 * M0 to G3 above were run before the printf lookup was added, so their counts
 * are out of six.
 * Linux x86_64 (image of 2026-11-16, before the jdk-27+7 merge), M0 only:
 * six of six checks pass, with libm.so.6 and "cos".  Not run: M1 and the G
 * mutants on Linux, and macOS.
 */
@SuppressWarnings("removal")
public class SymbolLookupGuardStaysOnCallerStackTest {

    static final String NATIVE_INVOCATION_PERMISSION =
        "au.zeus.jdk.authorization.guards.NativeInvocationPermission";

    static volatile boolean invocationWithheld;

    static final List<String> failures = new ArrayList<>();

    static boolean isApplicationDomain(ProtectionDomain domain) {
        return domain.getClassLoader() == ClassLoader.getSystemClassLoader();
    }

    static final class InvocationPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            return !(invocationWithheld
                    && isApplicationDomain(domain)
                    && permission.getClass().getName().equals(NATIVE_INVOCATION_PERMISSION));
        }
    }

    /**
     * One lookup under test.  nameFragment is lower case text the denied
     * permission's name must contain, or null where the library's own name is
     * not known to the test.
     */
    record Probe(String name, SymbolLookup lookup, String symbol, String nameFragment) { }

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

    static String libraryStem() {
        return System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win") ? "winmm" : "libm";
    }

    static void expectDeniedByInvocationPermission(Probe p) {
        try {
            Optional<MemorySegment> found = p.lookup().find(p.symbol());
            failures.add("withheld phase, NOT denied: " + p.name() + " returned " + found);
        } catch (AccessControlException e) {
            Permission denied = e.getPermission();
            if (denied == null || !denied.getClass().getName().equals(NATIVE_INVOCATION_PERMISSION)) {
                failures.add("withheld phase, denied for the wrong permission: " + p.name() + ": " + denied);
            } else if (p.nameFragment() != null
                    && !denied.getName().toLowerCase(Locale.ROOT).contains(p.nameFragment())) {
                failures.add("withheld phase, permission does not name the library: " + p.name()
                    + ": " + denied.getName());
            }
        } catch (Throwable other) {
            failures.add("withheld phase, wrong exception for " + p.name() + ": " + other);
        }
    }

    static void expectResolves(String phase, Probe p) {
        try {
            Optional<MemorySegment> found = p.lookup().find(p.symbol());
            if (found.isEmpty()) {
                failures.add(phase + ", empty result: " + p.name());
            }
        } catch (Throwable t) {
            failures.add(phase + ", should resolve: " + p.name() + ": " + t);
        }
    }

    public static void main(String[] args) throws Exception {
        Path lib = library();
        String symbol = librarySymbol();
        // loaded by the application class loader, so that loaderLookup sees it
        System.load(lib.toString());
        Arena arena = Arena.ofConfined();

        Probe loader = new Probe("loaderLookup().find(\"" + symbol + "\")",
            SymbolLookup.loaderLookup(), symbol, libraryStem());
        Probe library = new Probe("libraryLookup(path, arena).find(\"" + symbol + "\")",
            SymbolLookup.libraryLookup(lib, arena), symbol, libraryStem());
        Probe system = new Probe("defaultLookup().find(\"strlen\")",
            Linker.nativeLinker().defaultLookup(), "strlen", null);
        List<Probe> probes = new ArrayList<>(List.of(loader, library, system));
        // Windows only: the C runtime library does not export printf, so the
        // default lookup resolves it from SystemLookup's fallback table, a
        // second path that needs the same check for the same library.
        if (System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win")) {
            probes.add(new Probe("defaultLookup().find(\"printf\") from the Windows fallback table",
                system.lookup(), "printf", "ucrtbase"));
        }

        // Warm-up with no security manager: each lookup must find its symbol,
        // or the denials below could be a lookup that never worked.
        for (Probe p : probes) {
            if (p.lookup().find(p.symbol()).isEmpty()) {
                throw new RuntimeException(p.name() + " found nothing: the test would pass vacuously");
            }
        }

        Policy.setPolicy(new InvocationPolicy());
        System.setSecurityManager(new SecurityManager());

        invocationWithheld = true;
        for (Probe p : probes) expectDeniedByInvocationPermission(p);

        invocationWithheld = false;
        for (Probe p : probes) expectResolves("granted phase", p);

        int total = 2 * probes.size();
        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((total - failures.size()) + " of " + total + " checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }
}
