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
 * @summary With the shipped java.security and no override, the installed
 *          Policy is au.zeus.jdk.authorization.policy.ConcurrentPolicyFile.
 *          SECURITY_MODEL.md section 8, "Policy Model (ConcurrentPolicyFile)",
 *          defines the deployed policy model; the inherited
 *          sun.security.provider.PolicyFile is deprecated (inefficient and
 *          blocking) and must not be what a default install gets.
 * @author Claude Opus 5.5 (claude-opus-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm DefaultPolicyProviderTest
 */

import java.security.Policy;
import java.security.Security;

/**
 * Checks:
 * <ol>
 * <li>"configured provider": the policy.provider security property, as
 *     shipped, is unset or names ConcurrentPolicyFile.</li>
 * <li>"installed provider": Policy.getPolicy() returns a
 *     ConcurrentPolicyFile.  This is the check that matters: Policy.java
 *     loads any other named class in place of the default.</li>
 * </ol>
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Run with jtreg against build/windows-x86_64-server-release/images/jdk,
 * 2026-11-29.  With the fixed property (supplied by
 * -vmoption:-Djava.security.properties==<file> holding the working-tree
 * java.security line, policy.provider=...ConcurrentPolicyFile): both checks
 * PASS.
 * <ol>
 * <li>M1: set policy.provider=sun.security.provider.PolicyFile in
 *     src/java.base/share/conf/security/java.security (the trunk value at
 *     a10e9857329).
 *     EXPECTED: both checks fail.
 *     OBSERVED: both FAIL, each reporting sun.security.provider.PolicyFile,
 *     on that image as built, which still shipped the trunk value.</li>
 * </ol>
 */
public class DefaultPolicyProviderTest {

    private static final String EXPECTED =
            "au.zeus.jdk.authorization.policy.ConcurrentPolicyFile";

    public static void main(String[] args) {
        int failures = 0;

        String configured = Security.getProperty("policy.provider");
        if (configured == null || configured.isEmpty()
                || configured.equals(EXPECTED)) {
            System.out.println(new StringBuilder("PASS configured provider: ")
                    .append(configured));
        } else {
            failures++;
            System.out.println(new StringBuilder("FAIL configured provider: ")
                    .append(configured));
        }

        String installed = Policy.getPolicy().getClass().getName();
        if (installed.equals(EXPECTED)) {
            System.out.println(new StringBuilder("PASS installed provider: ")
                    .append(installed));
        } else {
            failures++;
            System.out.println(new StringBuilder("FAIL installed provider: ")
                    .append(installed));
        }

        if (failures > 0) {
            throw new RuntimeException(new StringBuilder().append(failures)
                    .append(" check(s) failed").toString());
        }
    }
}
