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
 * @summary The public constructor Thread(ThreadGroup, Runnable, String, long,
 *          boolean inheritInheritableThreadLocals) honours its last argument:
 *          false gives the new thread no inherited InheritableThreadLocal
 *          values and the system class loader as its context class loader;
 *          true inherits both.  This is the java.lang.Thread contract
 *          ("Inheritance when creating threads").  The context class loader
 *          decides which loader resolves classes for code on the thread, so
 *          inheriting it against the caller's explicit request is a
 *          thread-creation security property (SECURITY_MODEL.md section 11,
 *          "Thread Creation Security Semantics").
 * @author Claude Opus 5.5 (claude-opus-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm ThreadCtorInheritThreadLocalsTest
 */

import java.net.URL;
import java.net.URLClassLoader;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Checks: "inherit=false thread local", "inherit=false class loader",
 * "inherit=true thread local", "inherit=true class loader".
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Run 2026-11-29 with jtreg against
 * build/windows-x86_64-server-release/images/jdk, with the variant's classes
 * compiled by the image's javac and supplied by
 * -vmoption:--patch-module=java.base=<classes>.  Unmutated working tree:
 * every check PASS.
 * <ol>
 * <li>M1: in Thread's package-private constructor taking
 *     canCreatePlatformThread, pass 0 instead of characteristics (trunk
 *     a10e9857329).
 *     EXPECTED: both "inherit=false" checks fail.
 *     OBSERVED: exactly those two FAIL (thread local "parent"; the
 *     parent's URLClassLoader as context class loader).</li>
 * </ol>
 */
public class ThreadCtorInheritThreadLocalsTest {

    private static final InheritableThreadLocal<String> ITL = new InheritableThreadLocal<>();

    public static void main(String[] args) throws Exception {
        int failures = 0;
        ClassLoader custom = new URLClassLoader(new URL[0],
                ThreadCtorInheritThreadLocalsTest.class.getClassLoader());
        Thread.currentThread().setContextClassLoader(custom);
        ITL.set("parent");

        for (boolean inherit : new boolean[] { false, true }) {
            AtomicReference<String> seenLocal = new AtomicReference<>();
            AtomicReference<ClassLoader> seenLoader = new AtomicReference<>();
            Thread t = new Thread(null, () -> {
                seenLocal.set(ITL.get());
                seenLoader.set(Thread.currentThread().getContextClassLoader());
            }, "child", 0, inherit);
            t.start();
            t.join();

            String prefix = inherit ? "inherit=true " : "inherit=false ";
            boolean localOk = inherit ? "parent".equals(seenLocal.get()) : seenLocal.get() == null;
            boolean loaderOk = inherit ? seenLoader.get() == custom
                    : seenLoader.get() == ClassLoader.getSystemClassLoader();
            if (localOk) {
                System.out.println(new StringBuilder("PASS ").append(prefix).append("thread local"));
            } else {
                failures++;
                System.out.println(new StringBuilder("FAIL ").append(prefix)
                        .append("thread local: ").append(seenLocal.get()));
            }
            if (loaderOk) {
                System.out.println(new StringBuilder("PASS ").append(prefix).append("class loader"));
            } else {
                failures++;
                System.out.println(new StringBuilder("FAIL ").append(prefix)
                        .append("class loader: ").append(seenLoader.get()));
            }
        }
        if (failures > 0) {
            throw new RuntimeException(new StringBuilder().append(failures)
                    .append(" check(s) failed").toString());
        }
    }
}
