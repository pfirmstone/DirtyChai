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
 * @summary The policy that polpAudit (SecurityPolicyWriter) writes must contain
 *          every permission it recorded, whatever order the writer happens to
 *          visit its domains in.  The writer's own shutdown pass evaluates the
 *          recorded permissions, and that evaluation can itself trigger a
 *          permission check: with a SocketPermission in the policy,
 *          SocketPermission.inRange initialises SocketPermission$EphemeralRange,
 *          which reads the properties jdk.net.ephemeralPortRange.low and
 *          .high.  Those reads are recorded against the java.base
 *          java.net.SocketPermission domain while the writer is iterating the
 *          map it records into, and a domain added behind the iterator is
 *          never written.  Which domains land behind it follows from the hash
 *          of each domain's code source, so the output depended on the path
 *          of the directory the audited classes were loaded from.  A policy
 *          without the two reads is accepted when written and then fails the
 *          first time the real security manager evaluates a SocketPermission:
 *          ExceptionInInitializerError, caused by AccessControlException for
 *          the property read, in SocketPermission$EphemeralRange.  The test
 *          audits the same loopback workload from sixteen differently named
 *          directories, checks that every written policy grants both reads to
 *          the java.base SocketPermission domain, and replays the workload
 *          under the standard security manager with only that policy.
 *          Defends SECURITY_MODEL.md section 2, "Why polpAudit first?": the
 *          writer "observes actual runtime checks, and incrementally writes
 *          required grants", and section 14, whose deployment pattern audits
 *          first and deploys the written policy.  SECURITY_MODEL.md does not
 *          state completeness of the written policy as an invariant; the gap
 *          is reported, not worked around.
 * @author Claude Sonnet 5.5 (claude-sonnet-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @library /test/lib
 * @run main/othervm SecurityPolicyWriterIterationTest
 */

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import jdk.test.lib.process.OutputAnalyzer;
import jdk.test.lib.process.ProcessTools;

/**
 * For each of sixteen directory names the test copies its own classes to a
 * fresh directory with that name and runs, each in its own JVM:
 * <ol>
 * <li><b>Audit.</b> {@link Child} under polpAudit with an empty policy file,
 *     loaded from the copy.  The child checks which class path it was given
 *     and says so, so the test cannot pass vacuously by running every
 *     iteration from the one directory the harness chose.</li>
 * <li><b>Content.</b> The written policy has a grant for the code source
 *     {@code jrt:/java.base/java.net.SocketPermission} that contains
 *     {@code PropertyPermission "jdk.net.ephemeralPortRange.low", "read"} and
 *     the same for {@code .high}.</li>
 * <li><b>Replay.</b> The child again, under the standard security manager
 *     with only the written policy, doing one thing: listening on a random
 *     port in the range.  That makes the security manager compare a
 *     SocketPermission with the written {@code localhost:0} grant, which
 *     reaches SocketPermission.inRange and so SocketPermission$EphemeralRange.
 *     It is deliberately not the whole workload: whether a given in-range port
 *     is granted depends on the host's ephemeral range and on which ports the
 *     audit drew (a recorded port that the {@code localhost:0} grant already
 *     implies is dropped), which is a separate matter from this test, so an
 *     AccessControlException for the port is ignored.  An Error from the
 *     initialiser is not.  A first attempt that listened on port 0 only did
 *     not reach inRange and replayed cleanly without the reads.</li>
 * </ol>
 *
 * <p>The sixteen names are fixed, so a run is repeatable.  They are not chosen
 * to hit a particular order, which depends on the full path and so on the
 * directory jtreg gives the test.  Against the unfixed writer about one
 * directory in ten writes the reads, so the chance that all sixteen do is
 * negligible.
 *
 * <p>Not covered: two further domains the same pass loses,
 * {@code jrt:/java.base/sun.net.InetAddressCachePolicy} and
 * {@code jrt:/java.base/java.net.InetAddress}.  The replay passes without
 * them, so nothing shows they are required, and asserting them would fix a
 * claim nobody has verified.  The writer's other grants are checked by
 * SecurityPolicyWriterSocketTest.
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Run on Linux x86_64 with jtreg against a built image of the tree before the
 * jdk-27+7 merge (commit 76ecc4f367f; SecurityPolicyWriter.java is identical
 * at the merge commit).  Mutations were made to a copy of the writer and
 * loaded with {@code --patch-module java.base}; the source tree was not
 * modified.  Not run on Windows or macOS.
 * <ol>
 * <li>M0: the writer as it is.
 *     OBSERVED, two jtreg runs: FAIL both times.  The first run wrote the two
 *     reads in 1 of 16 directories and lacked both in the other 15; the second
 *     wrote them in 2 of 16 and lacked them in 14.  Which directories
 *     succeeded differed between the runs, because jtreg's work directory is
 *     part of each path.  In the first run the replay failed in 11 of the 15
 *     directories that lacked the reads, with ExceptionInInitializerError
 *     from SocketPermission$EphemeralRange (a read of
 *     jdk.net.ephemeralPortRange.low denied); in the other four the replay
 *     passed, so the content check, not the replay, is what catches every
 *     one.  No directory with both reads failed its replay.</li>
 * <li>M1: the writer with a dry pass added before the write loop, which
 *     evaluates every recorded permission with the policy and a fresh
 *     collection exactly as the write loop does, and repeats until the total
 *     of recorded domains and permissions stops changing (at most eight
 *     passes).
 *     OBSERVED, two jtreg runs: PASS both times, 16 of 16 policies with both
 *     reads, no replay failure.</li>
 * </ol>
 * M1 is a control for this test, not a proposed change: it was not reviewed
 * for the writer's other behaviour, and the full SecurityPolicyWriter test
 * group was not run against it.
 */
public class SecurityPolicyWriterIterationTest {

    static final String URL_PROPERTY = "ai.test.policyiter.classes.url";
    static final String PATH_PROPERTY = "ai.test.policyiter.classes.path";
    static final String WRITER_THREAD = "SecurityPolicyWriter policy creation thread";
    static final String SOCKET_PERMISSION_DOMAIN = "jrt:/java.base/java.net.SocketPermission";
    static final String[] REQUIRED_READS = {
        "jdk.net.ephemeralPortRange.low", "jdk.net.ephemeralPortRange.high"
    };
    static final String[] DIRECTORY_NAMES = {
        "a", "bb", "ccc", "dddd", "e1", "f22", "g333", "h4444",
        "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8"
    };
    static final int RANGE_LOW = 32768, RANGE_HIGH = 65535;

    /** The audited workload; replay mode repeats it under the written policy. */
    public static class Child {
        public static void main(String[] args) throws IOException {
            boolean replay = args.length > 0 && args[0].equals("replay");
            System.out.println("CHILD classpath=" + System.getProperty("java.class.path"));
            // Loopback sockets with ports inside the writer's default range,
            // whatever the OS hands out for port 0, plus one listen on port 0.
            InetAddress lo = InetAddress.getLoopbackAddress();
            new ServerSocket(0, 1, lo).close();
            if (replay) {
                // Evaluating a listen on a specific port against the written
                // localhost:0 grant reaches SocketPermission.inRange.  Whether
                // that port is granted depends on the host's ephemeral range
                // and is not under test, so an AccessControlException is
                // accepted; an Error from the initialiser is not.
                try {
                    new ServerSocket(randomRangePort(), 1, lo).close();
                } catch (java.security.AccessControlException expected) {
                    System.out.println("CHILD replay listen denied for the port: " + expected.getMessage());
                } catch (java.net.BindException inUse) {
                    System.out.println("CHILD replay port in use: " + inUse.getMessage());
                }
            } else {
                try (ServerSocket server = bindServer(lo);
                     Socket client = connectClient(lo, server.getLocalPort());
                     Socket accepted = server.accept()) {
                    System.out.println("CHILD socket port=" + server.getLocalPort()
                            + " client=" + client.getLocalPort());
                }
            }
            System.out.println("CHILD done replay=" + replay);
        }
    }

    private static int randomRangePort() {
        return RANGE_LOW + ThreadLocalRandom.current().nextInt(RANGE_HIGH - RANGE_LOW + 1);
    }

    private static ServerSocket bindServer(InetAddress lo) throws IOException {
        for (int i = 0; i < 100; i++) {
            ServerSocket server = new ServerSocket();
            try {
                server.bind(new InetSocketAddress(lo, randomRangePort()), 1);
                return server;
            } catch (java.net.BindException e) {
                server.close();
            }
        }
        throw new IOException("no free loopback port in " + RANGE_LOW + "-" + RANGE_HIGH);
    }

    private static Socket connectClient(InetAddress lo, int serverPort) throws IOException {
        for (int i = 0; i < 100; i++) {
            Socket client = new Socket();
            try {
                client.bind(new InetSocketAddress(lo, randomRangePort()));
            } catch (java.net.BindException e) {
                client.close();
                continue;
            }
            client.connect(new InetSocketAddress(lo, serverPort));
            return client;
        }
        throw new IOException("no free loopback client port in " + RANGE_LOW + "-" + RANGE_HIGH);
    }

    public static void main(String[] args) throws Exception {
        File testClasses = new File(System.getProperty("test.classes")).getCanonicalFile();
        List<String> failures = new ArrayList<>();
        int written = 0;

        for (String name : DIRECTORY_NAMES) {
            Path dir = Path.of("cp-" + name).toAbsolutePath();
            Files.createDirectories(dir);
            List<Path> own;
            try (Stream<Path> classes = Files.list(testClasses.toPath())) {
                own = classes.filter(p ->
                        p.getFileName().toString().startsWith("SecurityPolicyWriterIterationTest")
                        && p.getFileName().toString().endsWith(".class")).toList();
            }
            for (Path c : own) {
                Files.copy(c, dir.resolve(c.getFileName()), StandardCopyOption.REPLACE_EXISTING);
            }
            dir = dir.toRealPath();
            String classesPath = dir.toString();
            String classesUrl = stripSlash(dir.toUri().toString());

            Path policy = dir.resolveSibling("audit-" + name + ".policy");
            Files.deleteIfExists(policy);
            Files.createFile(policy);                                // audit from nothing
            Path paths = dir.resolveSibling("audit-" + name + ".properties");
            // Forward slashes: a backslash is an escape character in a .properties file.
            Files.writeString(paths,
                    URL_PROPERTY + "=" + classesUrl + "\n"
                    + PATH_PROPERTY + "=" + classesPath.replace('\\', '/') + "\n",
                    StandardCharsets.ISO_8859_1);

            OutputAnalyzer audit = run(name + " audit",
                    "-cp", classesPath,
                    "-Djava.security.manager=polpAudit",
                    "-Djava.security.policy==" + policy,
                    "-DpolpAudit.path.properties=" + paths,
                    Child.class.getName());
            if (audit.getExitValue() != 0) {
                failures.add(name + ": audit child exited with " + audit.getExitValue());
                continue;
            }
            if (!audit.getStdout().contains("CHILD classpath=" + classesPath + System.lineSeparator())
                    && !audit.getStdout().contains("CHILD classpath=" + classesPath + "\n")) {
                failures.add(name + ": the audit child did not run from " + classesPath
                        + "; the test would not vary the path.  Output:\n" + audit.getStdout());
                continue;
            }
            String err = audit.getStderr();
            int writerTrace = err.indexOf("Exception in thread \"" + WRITER_THREAD + "\"");
            if (writerTrace >= 0) {
                failures.add(name + ": the policy writer threw at shutdown:\n" + err.substring(writerTrace));
            }

            String text = Files.readString(policy, StandardCharsets.UTF_8);
            String domainBody = grantBodies(text, SOCKET_PERMISSION_DOMAIN);
            boolean complete = true;
            for (String property : REQUIRED_READS) {
                String read = "(?m)^\\s*permission\\s+java\\.util\\.PropertyPermission\\s+\""
                        + Pattern.quote(property) + "\"\\s*,\\s*\"read\"\\s*;";
                if (!Pattern.compile(read).matcher(domainBody).find()) {
                    failures.add(name + ": the policy has no PropertyPermission \"" + property
                            + "\", \"read\" in a grant for " + SOCKET_PERMISSION_DOMAIN);
                    complete = false;
                }
            }
            if (complete) {
                written++;
            }

            OutputAnalyzer replay = run(name + " replay",
                    "-cp", classesPath,
                    "-Djava.security.manager=default",
                    "-Djava.security.policy==" + policy,
                    "-D" + URL_PROPERTY + "=" + classesUrl,
                    "-D" + PATH_PROPERTY + "=" + classesPath,
                    Child.class.getName(), "replay");
            if (replay.getExitValue() != 0) {
                failures.add(name + ": replay under the written policy failed (exit "
                        + replay.getExitValue() + "):\n" + firstLines(replay.getStderr(), 6));
            }
        }

        System.out.println("policies with both reads: " + written + " of " + DIRECTORY_NAMES.length);
        if (!failures.isEmpty()) {
            throw new RuntimeException("SecurityPolicyWriter: " + failures.size() + " failure(s), "
                    + written + " of " + DIRECTORY_NAMES.length
                    + " policies complete:\n- " + String.join("\n- ", failures));
        }
        System.out.println("PASSED: every written policy contains the SocketPermission domain's property reads");
    }

    /** The concatenated bodies of every grant whose codebase is exactly {@code codebase}. */
    private static String grantBodies(String policy, String codebase) {
        Matcher m = Pattern.compile("(?s)grant\\s+codebase\\s+\"" + Pattern.quote(codebase)
                + "\"\\s*\\{(.*?)\\};").matcher(policy);
        StringBuilder bodies = new StringBuilder();
        while (m.find()) {
            bodies.append(m.group(1)).append('\n');
        }
        return bodies.toString();
    }

    private static String firstLines(String s, int n) {
        String[] lines = s.split("\\R");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(n, lines.length); i++) {
            sb.append(lines[i]).append('\n');
        }
        return sb.toString();
    }

    private static String stripSlash(String s) {
        while (s.length() > 1 && (s.endsWith("/") || s.endsWith("\\"))) s = s.substring(0, s.length() - 1);
        return s;
    }

    private static OutputAnalyzer run(String label, String... command) throws Exception {
        ProcessBuilder pb = ProcessTools.createTestJavaProcessBuilder(command);
        OutputAnalyzer out = new OutputAnalyzer(pb.start());
        System.out.println("----- child " + label + " (exit " + out.getExitValue() + ")");
        return out;
    }
}
