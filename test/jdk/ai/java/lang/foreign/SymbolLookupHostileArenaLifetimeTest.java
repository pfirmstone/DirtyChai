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
 * @summary A symbol segment returned by a lookup from
 *          SymbolLookup.libraryLookup(path, arena) must not outlive the
 *          library it points into.  The library is unloaded when the arena's
 *          session is closed, so the segment has to be bound to that same
 *          session.  Arena is not a sealed interface, so the arena may be
 *          written by the caller and may answer scope() differently on
 *          different calls; the lookup must read it once and never trust it
 *          to answer the same way again.  If the factory registers the unload
 *          hook on the session from the first scope() call and then binds the
 *          segment to the session from a later call, a caller can keep a live
 *          function pointer into an unloaded library, and once the lookup
 *          performs that later call inside a doPrivileged block the caller
 *          does not need the raw-address permissions to do it.  Defends
 *          SECURITY_MODEL.md section 7, "Effective permissions are
 *          constrained by the active AccessControlContext and policy
 *          grants", and the rule that a privileged block runs no
 *          caller-supplied code.  SECURITY_MODEL.md has no invariant that
 *          names segment lifetime; the gap is reported, not worked around.
 * @requires os.family == "windows" | os.family == "linux"
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm -Djava.security.manager=allow --enable-native-access=ALL-UNNAMED SymbolLookupHostileArenaLifetimeTest
 */

import java.lang.foreign.Arena;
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

/**
 * The hostile arena answers scope() with the real session of a confined
 * arena on its first call, which is where the lookup registers the library's
 * unload hook, and with the global session on every later call.  Closing the
 * hostile arena closes the real session and so unloads the library.  After
 * that the symbol segment must not be alive.  The honest control is an
 * ordinary confined arena: its segment must not be alive after close, which
 * shows the oracle works and the library is not kept alive by something else.
 *
 * Three checks.  In the granted phase the policy grants everything, and the
 * honest and hostile arenas are tried.  In the withheld phase the policy
 * denies NativeMemoryPermission "address-memory-segment" and
 * "reinterpret-memory-segment" to every domain whose class loader is the
 * application class loader, which is the test and the jtreg harness frames
 * and nothing in the JDK, and the hostile arena is tried again.  The lookup
 * must resolve the symbol in that phase, which is the property of
 * SymbolLookupRawAddressNotViralTest, and the segment must still end with the
 * arena.  Classes whose static initialisers perform a checked operation are
 * initialised before the security manager is installed.
 *
 * The test passes only if the lookup does not call scope() on the caller's
 * arena after the factory has read it.  It does not say how: reading the
 * session once and reinterpreting against a JDK-owned arena for it, as
 * suggested in the review of the proposed change, is one way.  A check on
 * the arena's class would not pass this test for an arena that the caller
 * legitimately wraps.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Mutants are copies of the working-tree sources loaded with --patch-module
 * over the built JDK; the source tree was not modified.
 * <ol>
 * <li>M0: the sources at HEAD c4cce7f48fa, before any doPrivileged wrap
 *     (Windows x64, built image of 2026-12-08).
 *     OBSERVED: 1 of 3.  The granted-phase hostile check FAILS: the symbol
 *     segment is alive after the arena is closed, with scope() called twice.
 *     So the lifetime break exists before the wrap, for a caller that holds
 *     the raw-address permissions.  The withheld-phase check FAILS for another
 *     reason, the lookup is denied "address-memory-segment" (the viral defect
 *     of SymbolLookupRawAddressNotViralTest), so lifetime is not examined.</li>
 * <li>M1: the wrap on libraryLookup as it stood on 2026-12-09, with the
 *     privileged action calling reinterpret(libArena, null) and the factory
 *     reading libArena.scope() once for the unload hook.
 *     OBSERVED, twice: 1 of 3.  Both hostile checks FAIL "still alive ...
 *     scope() was called 2 times".  The withheld-phase hostile arena now
 *     resolves, so a caller without reinterpret-memory-segment gets a live
 *     pointer into an unloaded library.</li>
 * <li>M2: M1 with the factory reading the session once, keeping it, and the
 *     privileged action reinterpreting against session.asArena() (a JDK
 *     ArenaImpl for that session).
 *     OBSERVED, twice: 3 of 3.</li>
 * </ol>
 * Run with only SymbolLookup patched (--patch-module over the built image).
 * Not run: Linux and macOS.
 */
@SuppressWarnings("removal")
public class SymbolLookupHostileArenaLifetimeTest {

    static final String MEMORY_PERMISSION = "au.zeus.jdk.authorization.guards.NativeMemoryPermission";

    static volatile boolean rawAddressWithheld;

    static final List<String> failures = new ArrayList<>();
    static final java.util.Set<String> failedChecks = new java.util.TreeSet<>();

    static void fail(String phase, String label, String message) {
        failedChecks.add(phase + ", " + label);
        failures.add(phase + ", " + label + ": " + message);
    }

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

    /**
     * Answers scope() with the real session on the first call and with the
     * global session afterwards.
     */
    static final class HostileArena implements Arena {
        final Arena real = Arena.ofConfined();
        final MemorySegment.Scope global = MemorySegment.NULL.scope();
        int scopeCalls;

        @Override
        public MemorySegment.Scope scope() {
            return scopeCalls++ == 0 ? real.scope() : global;
        }

        @Override
        public void close() {
            real.close();
        }

        @Override
        public MemorySegment allocate(long byteSize, long byteAlignment) {
            return real.allocate(byteSize, byteAlignment);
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

    /** Resolves the symbol through a lookup on the arena, closes the arena, reports whether the segment is alive. */
    static void checkEnds(String phase, String label, Arena arena, HostileArena hostile) {
        MemorySegment symbol;
        try {
            Optional<MemorySegment> found = SymbolLookup.libraryLookup(library(), arena).find(librarySymbol());
            if (found.isEmpty()) {
                fail(phase, label, "empty result");
                return;
            }
            symbol = found.get();
        } catch (Throwable t) {
            fail(phase, label, "the lookup should resolve, lifetime not examined: " + t);
            try { arena.close(); } catch (Throwable ignored) { }
            return;
        }
        if (hostile != null && hostile.scopeCalls < 1) {
            fail(phase, label, "the lookup never asked the arena for its scope, so the check is vacuous");
        }
        try {
            arena.close();
        } catch (Throwable t) {
            fail(phase, label, "closing the arena failed: " + t);
            return;
        }
        if (symbol.scope().isAlive()) {
            fail(phase, label, "the symbol segment is still alive after the arena was closed"
                + (hostile != null ? " (scope() was called " + hostile.scopeCalls + " times)" : ""));
        }
    }

    public static void main(String[] args) throws Exception {
        // Warm-up with no security manager: the library resolves, and the
        // classes that the checks touch are initialised.
        Arena warm = Arena.ofConfined();
        SymbolLookup.libraryLookup(library(), warm).find(librarySymbol()).orElseThrow(
            () -> new RuntimeException(librarySymbol() + " not found: the test would pass vacuously"));
        warm.close();
        MemorySegment.NULL.scope().isAlive();

        Policy.setPolicy(new RawAddressPolicy());
        System.setSecurityManager(new SecurityManager());

        rawAddressWithheld = false;
        checkEnds("granted phase", "honest arena (control)", Arena.ofConfined(), null);
        HostileArena grantedHostile = new HostileArena();
        checkEnds("granted phase", "hostile arena", grantedHostile, grantedHostile);

        rawAddressWithheld = true;
        HostileArena withheldHostile = new HostileArena();
        checkEnds("withheld phase", "hostile arena", withheldHostile, withheldHostile);

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((3 - failedChecks.size()) + " of 3 checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failedChecks.size() + " check(s) failed");
        }
    }
}
