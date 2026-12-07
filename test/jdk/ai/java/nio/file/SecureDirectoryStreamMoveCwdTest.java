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
 * @summary SecureDirectoryStream.move with a null target directory, which
 *          upstream 8367284 defines as the current working directory, must
 *          be mediated by a write check on the destination when a security
 *          manager is installed: a caller without write permission on the
 *          destination must not move the file, and the denial must be a
 *          SecurityException; a caller with it must succeed.  The fork's
 *          permission check in UnixSecureDirectoryStream.move dereferences
 *          the target directory, so with a null target it throws
 *          NullPointerException before any destination check is made.
 *          Defends SECURITY_MODEL.md section 4 guarantee 2, "Least
 *          privilege", and section 15 invariant 5, fail-secure on validation
 *          failure.  SECURITY_MODEL.md names no file-system invariant; the
 *          gap is reported, not worked around.
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @requires os.family != "windows"
 * @run main/othervm -Djava.security.manager=allow SecureDirectoryStreamMoveCwdTest
 */

import java.io.FilePermission;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.security.Permission;
import java.security.Policy;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;

/**
 * The policy grants everything to every domain except write on a path that
 * ends with the destination file name, to the application domain, while
 * cwdDestinationGranted is false.  The source and the cwd destination use
 * distinct file names so only the destination is selected.
 *
 * Phases, in order:
 * <ol>
 * <li>control: move to a second open directory with the destination granted.
 *     Succeeds today.  It stops the later phases failing because the
 *     stream, the policy or the file system is set up wrongly.</li>
 * <li>cwd destination denied: the file must not have moved (hole-side,
 *     passes today because the NPE is fail-closed) and the exception must
 *     be a SecurityException (fails today with NullPointerException).  The
 *     first of these is the guard against a fix that null-checks the target
 *     and skips the destination check.</li>
 * <li>cwd destination granted: the move must succeed and the file must be in
 *     the working directory (fails today).</li>
 * </ol>
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Run on Linux x86_64 against a built image that predates the jdk-27+7
 * merge, with the merged UnixSecureDirectoryStream from the working tree
 * compiled and loaded with --patch-module java.base.  Mutations were applied
 * to a copy; the source tree was not modified.  Not run on macOS.
 *
 * <ol>
 * <li>M0: the merged working-tree file.
 *     OBSERVED: two checks FAIL - the denial is a NullPointerException, not a
 *     SecurityException, and the granted move throws NullPointerException.
 *     The control and "the file must not move without permission" pass.</li>
 * <li>M1: M0 with the destination check skipped when the target is null
 *     (the naive null-guard).
 *     OBSERVED: three checks FAIL - "move to the working directory was NOT
 *     denied" and "the file MOVED without write permission on the
 *     destination", which show the hole-side check is load-bearing, and the
 *     granted-phase move, which fails only because the file already moved.</li>
 * </ol>
 */
@SuppressWarnings("removal")
public class SecureDirectoryStreamMoveCwdTest {

    static final String SOURCE_NAME = "moveCwdSource.txt";
    static final String DESTINATION_NAME = "moveCwdDestination.txt";

    static volatile boolean cwdDestinationGranted;

    static final List<String> failures = new ArrayList<>();

    static boolean isApplicationDomain(ProtectionDomain domain) {
        return domain.getClassLoader() == ClassLoader.getSystemClassLoader();
    }

    static final class DestinationPolicy extends Policy {
        @Override
        public boolean implies(ProtectionDomain domain, Permission permission) {
            if (!cwdDestinationGranted
                    && isApplicationDomain(domain)
                    && permission instanceof FilePermission
                    && permission.getActions().contains("write")
                    && permission.getName().endsWith(DESTINATION_NAME)) {
                return false;
            }
            return true;
        }
    }

    public static void main(String[] args) throws Exception {
        Path sourceDir = Files.createTempDirectory(Path.of("."), "moveCwdSrc");
        Path otherDir = Files.createTempDirectory(Path.of("."), "moveCwdOther");
        Path cwdDestination = Path.of(System.getProperty("user.dir")).resolve(DESTINATION_NAME);
        Path source = sourceDir.resolve(SOURCE_NAME);

        Files.writeString(source, "payload");
        try (DirectoryStream<Path> plain = Files.newDirectoryStream(sourceDir)) {
            if (!(plain instanceof SecureDirectoryStream)) {
                throw new RuntimeException("no SecureDirectoryStream support here: the test would pass vacuously");
            }
        }

        Policy.setPolicy(new DestinationPolicy());
        System.setSecurityManager(new SecurityManager());

        // control
        cwdDestinationGranted = true;
        try (SecureDirectoryStream<Path> from = (SecureDirectoryStream<Path>) Files.newDirectoryStream(sourceDir);
             SecureDirectoryStream<Path> to = (SecureDirectoryStream<Path>) Files.newDirectoryStream(otherDir)) {
            from.move(Path.of(SOURCE_NAME), to, Path.of(DESTINATION_NAME));
            if (!Files.exists(otherDir.resolve(DESTINATION_NAME)) || Files.exists(source)) {
                failures.add("control: move to a second open directory did not happen");
            }
            to.move(Path.of(DESTINATION_NAME), from, Path.of(SOURCE_NAME));
        } catch (Throwable t) {
            failures.add("control: " + t);
        }

        // cwd destination denied
        cwdDestinationGranted = false;
        try (SecureDirectoryStream<Path> from = (SecureDirectoryStream<Path>) Files.newDirectoryStream(sourceDir)) {
            try {
                from.move(Path.of(SOURCE_NAME), null, Path.of(DESTINATION_NAME));
                failures.add("denied: move to the working directory was NOT denied");
            } catch (SecurityException expected) {
                // fail-secure with the right exception type
            } catch (Throwable other) {
                failures.add("denied: wrong exception, expected SecurityException: " + other);
            }
            if (Files.exists(cwdDestination) || !Files.exists(source)) {
                failures.add("denied: the file MOVED without write permission on the destination");
            }
        } catch (Throwable t) {
            failures.add("denied phase setup: " + t);
        }

        // cwd destination granted
        cwdDestinationGranted = true;
        try (SecureDirectoryStream<Path> from = (SecureDirectoryStream<Path>) Files.newDirectoryStream(sourceDir)) {
            from.move(Path.of(SOURCE_NAME), null, Path.of(DESTINATION_NAME));
            if (!Files.exists(cwdDestination) || Files.exists(source)) {
                failures.add("granted: the file is not in the working directory after move");
            }
        } catch (Throwable t) {
            failures.add("granted: move to the working directory should succeed: " + t);
        }

        for (String f : failures) {
            System.out.println("FAIL: " + f);
        }
        System.out.println((4 - failures.size()) + " of 4 checks passed");
        if (!failures.isEmpty()) {
            throw new RuntimeException(failures.size() + " check(s) failed");
        }
    }
}
