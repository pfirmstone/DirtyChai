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
 * @summary A virtual thread that inherits a callAs user Subject re-binds it
 *          around its task (SECURITY_MODEL.md section 10, "Virtual Threads
 *          and Subject Context").  That re-binding must not change what the
 *          task does: an unchecked exception thrown by the task reaches the
 *          thread's UncaughtExceptionHandler as itself, exactly as it does on
 *          a virtual thread with no Subject, not wrapped in a
 *          CompletionException.
 * @author Claude Opus 5.5 (claude-opus-5-5) -- AI-authored under AI_POLICY.md 4.1 (Zone T)
 * @run main/othervm VirtualThreadUncaughtExceptionTest
 */

import java.util.Collections;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import javax.security.auth.Subject;
import javax.security.auth.UserSubject;
import javax.security.auth.x500.X500Principal;

/**
 * Checks: "without Subject" (control: the handler receives the thrown
 * exception) and "with Subject" (the same, on a virtual thread started inside
 * callAs).
 *
 * <h2>Negative controls (AI_POLICY.md 5.3)</h2>
 * Run 2026-11-29 with jtreg against
 * build/windows-x86_64-server-release/images/jdk, with the variant's classes
 * compiled by the image's javac and supplied by
 * -vmoption:--patch-module=java.base=<classes>.  Unmutated working tree:
 * every check PASS.
 * <ol>
 * <li>M1: remove the {@code catch (RuntimeException e) { throw e; }} clause
 *     from Subject.callNoCheck, so every exception is wrapped.
 *     EXPECTED: "with Subject" fails, reporting CompletionException.
 *     OBSERVED: only "with Subject" FAIL (handler received
 *     java.util.concurrent.CompletionException wrapping the marker).</li>
 * </ol>
 */
public class VirtualThreadUncaughtExceptionTest {

    private static final class Marker extends RuntimeException {
        private static final long serialVersionUID = 1L;
        Marker() { super("marker"); }
    }

    private static Throwable runAndCatch(boolean withSubject) throws Exception {
        AtomicReference<Throwable> caught = new AtomicReference<>();
        Thread.Builder builder = Thread.ofVirtual()
                .uncaughtExceptionHandler((t, e) -> caught.set(e));
        Runnable thrower = () -> { throw new Marker(); };
        if (withSubject) {
            UserSubject u = new UserSubject(true, Set.of(new X500Principal("CN=alice")),
                    Collections.emptySet(), Collections.emptySet());
            Subject.callAs(() -> { builder.start(thrower).join(); return null; }, u);
        } else {
            builder.start(thrower).join();
        }
        return caught.get();
    }

    public static void main(String[] args) throws Exception {
        int failures = 0;
        for (boolean withSubject : new boolean[] { false, true }) {
            Throwable t = runAndCatch(withSubject);
            String name = withSubject ? "with Subject" : "without Subject";
            if (t instanceof Marker) {
                System.out.println(new StringBuilder("PASS ").append(name));
            } else {
                failures++;
                System.out.println(new StringBuilder("FAIL ").append(name)
                        .append(": handler received ").append(t));
            }
        }
        if (failures > 0) {
            throw new RuntimeException(new StringBuilder().append(failures)
                    .append(" check(s) failed").toString());
        }
    }
}
