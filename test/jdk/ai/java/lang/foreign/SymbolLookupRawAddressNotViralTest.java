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
 * @summary Resolving a symbol in a library the caller is already authorised
 *          to use must not also demand NativeMemoryPermission
 *          "address-memory-segment" and "reinterpret-memory-segment" from the
 *          caller, in any of the three lookups (loaderLookup, libraryLookup
 *          and the default lookup).  The lookup builds its result segment
 *          from an address it obtained itself, so those two checks are an
 *          internal mechanic, not an authority decision about the caller.
 *          The direct entry points, MemorySegment.ofAddress and
 *          MemorySegment.reinterpret called by the caller, must stay denied.
 *          The second run, "cold", makes the first touch of the default
 *          lookup happen under the security manager on a stack that lacks
 *          the two permissions; the lookup's class initialiser must not be
 *          the thing that fails.  Defends SECURITY_MODEL.md section 7,
 *          "Effective permissions are constrained by the active
 *          AccessControlContext and policy grants", and the placement rule of
 *          MERGE_SECURITY_ASSESSMENT_RUBRIC.md section 2.  Extends
 *          SymbolLookupPlumbingPermissionTest, which covers the default
 *          lookup only and initialises it before the security manager is
 *          installed.  SECURITY_MODEL.md has no invariant that names this
 *          property; the gap is reported, not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupRawAddressNotViralTest warm
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupRawAddressNotViralTest cold
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupRawAddressNotViralTest fileread
 */

import java.lang.foreign.Arena;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.Callable;

/**
 * Warm run: all three lookups are built and each symbol resolved before the
 * security manager is installed, so only find() runs on a denied stack.  The
 * withheld phase denies the two raw-address permissions to every domain whose
 * class loader is the application class loader, which is the test and the
 * jtreg harness frames and nothing in the JDK, and grants everything else.
 * Three checks resolve a symbol and must succeed.  Two hole-side checks call
 * MemorySegment.ofAddress and reinterpret directly and must be denied, which
 * is what separates a real fix from deleting the guards.  The granted phase
 * grants everything and repeats the three lookups, so a withheld-phase
 * failure cannot come from the lookup or the environment.
 *
 * On Windows the warm run adds a fourth lookup, printf, which the default
 * lookup resolves from SystemLookup's fallback table instead of the C runtime
 * library.  It must resolve, before the security manager is installed and in
 * both phases; it is the only check that fails if the resize of the table's
 * segment in the lookup's initialiser is lost.
 *
 * Cold run: only the default lookup, and only its first touch happens under
 * the security manager.  MemorySegment, whose interface initialiser also runs
 * a checked ofAddress, and the Linker are initialised first, so the only
 * class initialiser left on the denied stack is the one under test.  An empty
 * result means the lookup was disabled, which SystemLookup does by swallowing
 * the initialiser's exception.
 *
 * Fileread run: the same property for a different piece of plumbing.  A
 * lookup that has to work out the name of its own library, to put it in the
 * NativeInvocationPermission it checks, must not make the caller pay for that
 * with a java.io.FilePermission to read the library file.  The lookups are
 * built and each symbol resolved before the security manager is installed;
 * the withheld phase then denies every FilePermission to the application
 * class loader's domains.  Every lookup, including printf on Windows, must
 * resolve; a direct read of the library file by the caller must be denied,
 * which shows the policy really withholds it; and the granted phase repeats
 * the lookups.
 *
 * Not covered, reported by the review of the proposed change: the
 * loaderLookup() factory still checks NativeMemoryPermission "global-arena"
 * on the caller's stack, and the MemorySegment interface initialiser still
 * runs a checked ofAddress; both are built or initialised before the security
 * manager here.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Mutants are copies of the working-tree sources loaded with --patch-module
 * over the built JDK; the source tree was not modified.
 * <ol>
 * <li>M0: unmodified built image (Windows x64, 2026-12-08 build).
 *     OBSERVED: warm run 5 of 8; the three non-viral lookups fail with
 *     AccessControlException for "address-memory-segment", raised inside the
 *     lookup while the caller's frames are on the stack.  Cold run (run
 *     alone, because jtreg stops after the first failing @run): 0 of 2, both
 *     results empty, so the default lookup was disabled by the first touch.</li>
 * <li>M1: doPrivileged around only the ofAddress and reinterpret calls at
 *     all four sites (loaderLookup, libraryLookup, SystemLookup.lookup, and
 *     the Windows reinterpret in the SystemLookup initialiser, whose result
 *     is kept).
 *     OBSERVED: warm 8 of 8 and cold 2 of 2 before the Windows printf check
 *     was added; with it, warm 10 of 10 and cold 2 of 2.</li>
 * <li>D1: the working tree of 2026-12-09, in which the privileged action
 *     around the Windows reinterpret discards its result, so the fallback
 *     table segment keeps size zero.
 *     OBSERVED, built image: the test throws before the security manager is
 *     installed, "defaultLookup().find("printf") throws ...", from an
 *     IndexOutOfBoundsException (byteSize 0).  The same tree passed
 *     SymbolLookupPlumbingPermissionTest and the earlier version of this
 *     test, so the printf check is what catches it.</li>
 * <li>R1 to R4: M1 with one site reverted to the original code.
 *     OBSERVED: R1 (loaderLookup) warm 7 of 8, loaderLookup fails; R2
 *     (libraryLookup) warm 7 of 8, libraryLookup fails; R3 (default lookup)
 *     warm 7 of 8, defaultLookup fails; R4 (the Windows reinterpret in the
 *     SystemLookup initialiser) warm 8 of 8 but cold 0 of 2, both results
 *     empty.  So every site is load-bearing, and the cold run is the only
 *     check that sees site 4.  With the printf check added, R4 measured warm
 *     10 of 10 and cold 0 of 2; R1 to R3 and M0 were not rerun after it was
 *     added, and their figures above are from before.</li>
 * <li>The fileread run, added 2026-12-10 (Windows x64, image built that
 *     day).  As built, with the fallback path calling toRealPath() inside the
 *     find() lambda: 8 of 9, printf is denied java.io.FilePermission read on
 *     ucrtbase.dll; warm 10 of 10 and cold 2 of 2.  With a --patch-module
 *     copy that computes the name once in the initialiser: 9 of 9, warm 10 of
 *     10, cold 2 of 2.  The fileread run was not run on Linux or macOS.</li>
 * </ol>
 * Linux x86_64 (image of 2026-11-16, before the jdk-27+7 merge), M0 only,
 * warm run: 5 of 8, the same three lookups fail for the same permission.  The
 * cold run was not reached there because jtreg stops after the first failing
 * @run.  Not run: M1 and the mutants on Linux, and macOS (site 4 is Windows
 * only).  The cold run does not
 * show whether M1 survives a first touch on a stack that also lacks
 * NativeInvocationPermission; the review of the proposed change found that it
 * does not, and that is a separate defect (a swallowed SecurityException in
 * SystemLookup.makeSystemLookup).
 */
@SuppressWarnings("removal")
public class SymbolLookupRawAddressNotViralTest {

    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";

    static volatile boolean rawAddressWithheld;
    static volatile boolean fileReadWithheld;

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
            if (fileReadWithheld
                    && isApplicationDomain(domain)
                    && permission instanceof java.io.FilePermission) {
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

    static void expectResolves(String phase, Case c) {
        try {
            Object result = c.call().call();
            if (result instanceof Optional<?> o && o.isEmpty()) {
                failures.add(phase + ", empty result: " + c.name());
            }
        } catch (Throwable t) {
            failures.add(phase + ", should resolve: " + c.name() + ": " + t);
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

    public static void main(String[] args) throws Exception {
        int total = switch (args[0]) {
            case "warm" -> runWarm();
            case "cold" -> runCold();
            case "fileread" -> runFileRead();
            default -> throw new IllegalArgumentException("unknown run: " + args[0]);
        };
        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println(args[0] + ": " + (total - failures.size()) + " of " + total + " checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }

    static int runWarm() throws Exception {
        Path lib = library();
        String symbol = librarySymbol();
        // loaded by the application class loader, so that loaderLookup sees it
        System.load(lib.toString());
        Arena arena = Arena.ofConfined();

        SymbolLookup loader = SymbolLookup.loaderLookup();
        SymbolLookup library = SymbolLookup.libraryLookup(lib, arena);
        SymbolLookup system = Linker.nativeLinker().defaultLookup();

        // Warm-up with no security manager: each lookup must find its symbol,
        // and the default lookup yields a native segment for the reinterpret
        // check.  Otherwise the checks below could pass vacuously.
        MemorySegment strlen = null;
        for (SymbolLookup l : List.of(loader, library, system)) {
            String s = (l == system) ? "strlen" : symbol;
            MemorySegment found = l.find(s).orElseThrow(
                () -> new RuntimeException(s + " not found: the test would pass vacuously"));
            if (l == system) strlen = found;
        }
        final MemorySegment nativeSegment = strlen;
        MemorySegment.ofAddress(0L);
        nativeSegment.reinterpret(8);

        // Windows only: printf is not exported by the C runtime library, so
        // the default lookup resolves it from SystemLookup's fallback table,
        // which is read through a segment that the lookup's initialiser has
        // to resize.  A change that keeps that resize from taking effect
        // makes the lookup throw here, with no permission involved.
        final boolean windows = isWindows();
        if (windows) {
            try {
                system.find("printf").orElseThrow(
                    () -> new RuntimeException("printf not found: the test would pass vacuously"));
            } catch (IndexOutOfBoundsException e) {
                throw new RuntimeException("defaultLookup().find(\"printf\") throws before the security manager"
                    + " is installed: the fallback table segment is not resized, which is a defect in the"
                    + " lookup and not a permission failure", e);
            }
        }

        Case viaLoader = new Case("loaderLookup().find(\"" + symbol + "\")", () -> loader.find(symbol));
        Case viaLibrary = new Case("libraryLookup(path, arena).find(\"" + symbol + "\")", () -> library.find(symbol));
        Case viaDefault = new Case("defaultLookup().find(\"strlen\")", () -> system.find("strlen"));
        Case direct = new Case("direct ofAddress denied", () -> MemorySegment.ofAddress(0L));
        Case directReinterpret = new Case("direct reinterpret denied", () -> nativeSegment.reinterpret(8));

        Policy.setPolicy(new RawAddressPolicy());
        System.setSecurityManager(new SecurityManager());

        Case viaFallback = new Case("defaultLookup().find(\"printf\") from the Windows fallback table",
            () -> system.find("printf"));

        rawAddressWithheld = true;
        expectResolves("withheld phase, non-viral", viaLoader);
        expectResolves("withheld phase, non-viral", viaLibrary);
        expectResolves("withheld phase, non-viral", viaDefault);
        if (windows) expectResolves("withheld phase, non-viral", viaFallback);
        expectDenied(direct);
        expectDenied(directReinterpret);

        rawAddressWithheld = false;
        expectResolves("granted phase", viaLoader);
        expectResolves("granted phase", viaLibrary);
        expectResolves("granted phase", viaDefault);
        if (windows) expectResolves("granted phase", viaFallback);
        return windows ? 10 : 8;
    }

    static boolean isWindows() {
        return System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("win");
    }

    static int runFileRead() throws Exception {
        Path lib = library();
        String symbol = librarySymbol();
        // loaded by the application class loader, so that loaderLookup sees it
        System.load(lib.toString());
        Arena arena = Arena.ofConfined();

        SymbolLookup loader = SymbolLookup.loaderLookup();
        SymbolLookup library = SymbolLookup.libraryLookup(lib, arena);
        SymbolLookup system = Linker.nativeLinker().defaultLookup();

        List<Case> lookups = new ArrayList<>();
        lookups.add(new Case("loaderLookup().find(\"" + symbol + "\")", () -> loader.find(symbol)));
        lookups.add(new Case("libraryLookup(path, arena).find(\"" + symbol + "\")", () -> library.find(symbol)));
        lookups.add(new Case("defaultLookup().find(\"strlen\")", () -> system.find("strlen")));
        if (isWindows()) {
            lookups.add(new Case("defaultLookup().find(\"printf\") from the Windows fallback table",
                () -> system.find("printf")));
        }

        // Warm-up with no security manager: each lookup must find its symbol,
        // or the checks below could pass vacuously.
        for (Case c : lookups) {
            if (((Optional<?>) c.call().call()).isEmpty()) {
                throw new RuntimeException(c.name() + " found nothing: the test would pass vacuously");
            }
        }
        Case directRead = new Case("direct read of the library file denied", () -> Files.size(lib));
        directRead.call().call();

        Policy.setPolicy(new RawAddressPolicy());
        System.setSecurityManager(new SecurityManager());

        fileReadWithheld = true;
        for (Case c : lookups) expectResolves("withheld phase, no FilePermission", c);
        expectDenied(directRead);

        fileReadWithheld = false;
        for (Case c : lookups) expectResolves("granted phase", c);
        return 2 * lookups.size() + 1;
    }

    static int runCold() throws Exception {
        // Initialise the classes whose static initialisers perform a checked
        // operation, other than the default lookup itself, so that the first
        // denied stack does not poison them.
        Linker linker = Linker.nativeLinker();
        MemorySegment.NULL.address();

        Case first = new Case("cold first touch: defaultLookup().find(\"strlen\")",
            () -> linker.defaultLookup().find("strlen"));

        Policy.setPolicy(new RawAddressPolicy());
        System.setSecurityManager(new SecurityManager());

        rawAddressWithheld = true;
        expectResolves("withheld phase, non-viral", first);

        // A failed first touch must not disable the lookup for good, so the
        // granted phase, which has every permission, must resolve too.
        rawAddressWithheld = false;
        expectResolves("granted phase, after the first touch", first);
        return 2;
    }
}
