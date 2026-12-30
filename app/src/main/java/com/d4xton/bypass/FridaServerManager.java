package com.d4xton.bypass;

import android.content.Context;
import android.util.Log;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.MessageDigest;

import org.tukaani.xz.XZInputStream;

/**
 * Owns the bundled frida-server and the tiny Zymbiote repair helper. The compressed server
 * travels inside the APK, is unpacked to app cache, copied over ADB to /data/local/tmp/d4xton
 * (normal user storage), started on a random loopback port as root, and stopped cleanly.
 *
 * Frida 17's Zymbiote spawn injection patches the last code page of libmedia.so in zygote
 * and two function-pointer slots in zygote. If frida-server is killed before it can revert
 * those patches, newly started games crash. The repair helper restores the original page
 * and both pointers from the real system libraries before and after every Frida run.
 *
 * No command in this class touches /system, /vendor, /product, boot images or mount tables.
 */
final class FridaServerManager {
    private static final String TAG = "D4xtonFridaServer";
    private static final String ASSET_NAME = "frida-server.xz";
    private static final String LOCAL_NAME = "frida-server-17.32.1-arm64";
    // SHA-256 of the decompressed official frida-server 17.32.1 for android-arm64.
    private static final String EXPECTED_SHA256 =
            "e458ece647caec570c5c258e9b5a08fdb444201cd01121e559e755763f87f1ef";

    private static final String ASSET_ZYMFIX = "fixzymbiote";
    private static final String LOCAL_ZYMFIX = "fixzymbiote";
    // SHA-256 of the bundled arm64 zygote/Zymbiote repair helper.
    private static final String EXPECTED_ZYMFIX_SHA256 =
            "311bb7fd2c90f6e55ceada11f24b6200eef9949b6653f10de79ba14eb19a4879";

    interface LogSink {
        void line(String message);
    }

    // Ask frida-server to shut down normally so RoboLauncher.close() can revert its zygote
    // patches. Only force-kill if it has not exited after eight seconds.
    private static final String GRACEFUL_STOP_CMD =
            "p=$(cat " + AdbManager.REMOTE_FRIDA_PID + " 2>/dev/null); " +
                    "if [ -n \"$p\" ] && grep -qa d4xton /proc/$p/cmdline 2>/dev/null; then " +
                    "kill -TERM \"$p\" 2>/dev/null; i=0; " +
                    "while [ $i -lt 80 ] && kill -0 \"$p\" 2>/dev/null; do sleep 0.1; i=$((i+1)); done; " +
                    "if kill -0 \"$p\" 2>/dev/null; then kill -9 \"$p\" 2>/dev/null; fi; fi; " +
                    "rm -f " + AdbManager.REMOTE_FRIDA_PID;

    private static final String KILL_CMD =
            "p=$(cat " + AdbManager.REMOTE_FRIDA_PID + " 2>/dev/null); " +
                    "if [ -n \"$p\" ] && grep -qa d4xton /proc/$p/cmdline 2>/dev/null; then " +
                    "kill -9 \"$p\" 2>/dev/null; fi; " +
                    "rm -f " + AdbManager.REMOTE_FRIDA_PID;

    private FridaServerManager() {
    }

    /** Returns true when the verified Frida server binary is already in user storage. */
    static boolean isFridaInstalled(AdbManager adb) {
        if (adb == null || !adb.isSessionConnected()) return false;
        try {
            return EXPECTED_SHA256.equalsIgnoreCase(adb.remoteSha256(AdbManager.REMOTE_FRIDA));
        } catch (Exception e) {
            Log.d(TAG, "isFridaInstalled: " + e.getMessage());
            return false;
        }
    }

    /**
     * Installs or refreshes the bundled Frida server in /data/local/tmp/d4xton and verifies
     * its SHA-256. Works from the Root &amp; Frida tab without starting the server.
     */
    static void installFrida(Context context, AdbManager adb, LogSink log) throws Exception {
        if (adb.getRootMode() == null) {
            throw new IOException("Root access is not ready. Pair and connect again.");
        }
        File local = ensureLocalBinary(context);
        if (!adb.ensureWorkDir()) {
            throw new IOException("Could not create /data/local/tmp/d4xton.");
        }
        String remoteSha = adb.remoteSha256(AdbManager.REMOTE_FRIDA);
        if (EXPECTED_SHA256.equalsIgnoreCase(remoteSha)) {
            logLine(log, "Frida server is already installed.");
            return;
        }
        logLine(log, "Copying Frida server to /data/local/tmp/d4xton…");
        SyncClient.pushFile(adb, AdbManager.REMOTE_FRIDA_TMP, local);
        AdbManager.ShellResult mv = adb.runShell(
                "chmod 755 " + AdbManager.REMOTE_FRIDA_TMP + " && mv -f "
                        + AdbManager.REMOTE_FRIDA_TMP + " " + AdbManager.REMOTE_FRIDA, 10000);
        remoteSha = adb.remoteSha256(AdbManager.REMOTE_FRIDA);
        if (!EXPECTED_SHA256.equalsIgnoreCase(remoteSha)) {
            throw new IOException("The Frida server copy did not pass its integrity check."
                    + (mv.output.trim().isEmpty() ? "" : " (" + mv.output.trim() + ")"));
        }
        logLine(log, "Frida server installed and verified.");
    }

    /**
     * Pushes the zygote repair helper if needed and restores the three Zymbiote patches in
     * every zygote process. Safe to call repeatedly; reports whether all fixes succeeded.
     */
    static boolean repairZygote(Context context, AdbManager adb, LogSink log) {
        try {
            if (adb.getRootMode() == null || !adb.isSessionConnected()) return false;
            ensureRemoteZygoteFixer(context, adb, log);
            AdbManager.RootResult rr = adb.runRoot(AdbManager.REMOTE_ZYMFIX + " --fix", 12000);
            if (!rr.ok) {
                if (rr.timedOut) {
                    logLine(log, "Note: Frida hook repair timed out.");
                } else {
                    logLine(log, "Note: Frida hook repair returned " + rr.code + ".");
                }
                return false;
            }
            String summary = "";
            for (String line : rr.output.split("\\r?\\n")) {
                String t = line.trim();
                if (t.startsWith("RESULT ")) summary = t;
            }
            logLine(log, summary.isEmpty() ? "Frida hooks repaired." : "Frida repair: " + summary);
            return true;
        } catch (Exception e) {
            Log.w(TAG, "repairZygote failed", e);
            logLine(log, "Note: could not repair Frida hooks: " + clip(e.getMessage(), 160));
            return false;
        }
    }

    /**
     * Called after ADB + root are confirmed. Ensures the repair helper is available and heals
     * any leftover Zymbiote corruption left by an older version or a crashed Frida process.
     */
    static void prepareAfterConnect(Context context, AdbManager adb, LogSink log) {
        try {
            if (adb.getRootMode() == null || !adb.isSessionConnected()) return;
            if (!adb.ensureWorkDir()) return;
            ensureRemoteZygoteFixer(context, adb, log);
            repairZygote(context, adb, log);
        } catch (Exception e) {
            Log.w(TAG, "prepareAfterConnect: " + e.getMessage());
        }
    }

    /**
     * Makes sure the server is present in user storage and starts it. Returns the loopback port.
     * Callers must call stopServer(context, adb, log) in a finally block once a port has been
     * returned. The server is started with --disable-preload so starting it never patches
     * zygote; only an actual spawn does, and stopServer always repairs afterwards.
     */
    static int startServer(Context context, AdbManager adb, LogSink log) throws Exception {
        if (adb.getRootMode() == null) {
            throw new IOException("Root access is not ready. Pair and connect again.");
        }
        if (!adb.ensureWorkDir()) {
            throw new IOException("Could not create /data/local/tmp/d4xton.");
        }

        ensureRemoteZygoteFixer(context, adb, log);
        logLine(log, "Stopping any old Frida server and clearing zygote hooks…");
        try {
            adb.runRoot(GRACEFUL_STOP_CMD, 12000);
        } catch (Exception ignored) {
        }
        repairZygote(context, adb, log);
        installFrida(context, adb, log);

        Exception lastError = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            int port = pickFreeLoopbackPort();
            logLine(log, "Starting Frida server on loopback port " + port + "…");
            // Start in a new session with no controlling terminal. Otherwise, closing the ADB
            // shell stream can send SIGHUP to the server and kill it right after launch.
            String startCmd = "setsid sh -c 'echo $$ > " + AdbManager.REMOTE_FRIDA_PID
                    + "; exec " + AdbManager.REMOTE_FRIDA + " --disable-preload -l 127.0.0.1:" + port
                    + " >" + AdbManager.REMOTE_FRIDA_LOG + " 2>&1 </dev/null' </dev/null >/dev/null 2>&1 & sleep 1";
            AdbManager.RootResult rr = adb.runRoot(startCmd, 12000);
            if (!rr.ok) {
                String detail = rr.output.trim();
                if (rr.timedOut) detail = "Root command timed out.";
                throw new IOException("The headset did not allow the root Frida server to start."
                        + (detail.isEmpty() ? "" : " " + clip(detail, 240)));
            }

            if (waitListening(port, 9000)) {
                return port;
            }

            String tail = adb.tailFridalog();
            lastError = new IOException("Frida server did not open its loopback port."
                    + (tail.isEmpty() ? "" : " Log: " + tail));
            Log.w(TAG, "start attempt " + (attempt + 1) + " failed: " + lastError.getMessage());
            try {
                adb.runRoot(GRACEFUL_STOP_CMD, 12000);
            } catch (Exception ignored) {
            }
            repairZygote(context, adb, log);
        }
        throw lastError != null ? lastError : new IOException("Frida server did not start.");
    }

    static void stopServer(Context context, AdbManager adb, LogSink log) {
        try {
            AdbManager.RootResult rr = adb.runRoot(GRACEFUL_STOP_CMD, 14000);
            if (rr.ok) {
                logLine(log, "Frida server stopped cleanly.");
            } else {
                logLine(log, "Note: Frida server stop returned " + rr.code + ".");
            }
        } catch (Exception e) {
            Log.d(TAG, "stopServer: " + e.getMessage());
            logLine(log, "Note: Frida server stop: " + clip(e.getMessage(), 120));
        }
        repairZygote(context, adb, log);
        logLine(log, "Zygote Frida hooks cleared. Agent stays in the game process.");
    }

    private static void ensureRemoteZygoteFixer(Context context, AdbManager adb, LogSink log) throws Exception {
        File local = ensureLocalHelper(context);
        if (!adb.ensureWorkDir()) {
            throw new IOException("Could not create /data/local/tmp/d4xton.");
        }
        String remoteSha = adb.remoteSha256(AdbManager.REMOTE_ZYMFIX);
        if (EXPECTED_ZYMFIX_SHA256.equalsIgnoreCase(remoteSha)) return;
        SyncClient.pushFile(adb, AdbManager.REMOTE_ZYMFIX_TMP, local);
        AdbManager.ShellResult mv = adb.runShell(
                "chmod 755 " + AdbManager.REMOTE_ZYMFIX_TMP + " && mv -f "
                        + AdbManager.REMOTE_ZYMFIX_TMP + " " + AdbManager.REMOTE_ZYMFIX, 10000);
        remoteSha = adb.remoteSha256(AdbManager.REMOTE_ZYMFIX);
        if (!EXPECTED_ZYMFIX_SHA256.equalsIgnoreCase(remoteSha)) {
            throw new IOException("The Frida repair helper did not pass its integrity check."
                    + (mv.output.trim().isEmpty() ? "" : " (" + mv.output.trim() + ")"));
        }
    }

    private static File ensureLocalHelper(Context context) throws Exception {
        File cacheDir = context.getCacheDir();
        File target = new File(cacheDir, LOCAL_ZYMFIX);
        if (target.isFile() && EXPECTED_ZYMFIX_SHA256.equalsIgnoreCase(sha256(target))) {
            return target;
        }
        File tmp = new File(cacheDir, LOCAL_ZYMFIX + ".tmp");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        long total = 0;
        try (InputStream in = context.getAssets().open(ASSET_ZYMFIX);
             OutputStream out = new BufferedOutputStream(new FileOutputStream(tmp))) {
            byte[] buf = new byte[32 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
                out.write(buf, 0, n);
                total += n;
            }
        } catch (Exception e) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Could not unpack the bundled Frida repair helper: " + e.getMessage(), e);
        }
        String actual = hex(md.digest());
        if (!EXPECTED_ZYMFIX_SHA256.equalsIgnoreCase(actual) || total < 100_000) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Bundled Frida repair helper failed its integrity check.");
        }
        if (target.exists() && !target.delete()) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Could not replace the cached Frida repair helper.");
        }
        if (!tmp.renameTo(target)) {
            throw new IOException("Could not store the unpacked Frida repair helper.");
        }
        return target;
    }

    private static File ensureLocalBinary(Context context) throws Exception {
        File cacheDir = context.getCacheDir();
        File target = new File(cacheDir, LOCAL_NAME);
        if (target.isFile() && EXPECTED_SHA256.equalsIgnoreCase(sha256(target))) {
            return target;
        }
        File tmp = new File(cacheDir, LOCAL_NAME + ".tmp");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        long total = 0;
        try (InputStream raw = context.getAssets().open(ASSET_NAME);
             InputStream in = new XZInputStream(raw);
             OutputStream out = new BufferedOutputStream(new FileOutputStream(tmp))) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
                out.write(buf, 0, n);
                total += n;
            }
        } catch (Exception e) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Could not unpack the bundled Frida server: " + e.getMessage(), e);
        }
        String actual = hex(md.digest());
        if (!EXPECTED_SHA256.equalsIgnoreCase(actual)) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Bundled Frida server failed its integrity check.");
        }
        if (total < 1_000_000) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Bundled Frida server is empty.");
        }
        if (target.exists() && !target.delete()) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw new IOException("Could not replace the cached Frida server.");
        }
        if (!tmp.renameTo(target)) {
            throw new IOException("Could not store the unpacked Frida server.");
        }
        return target;
    }

    private static String sha256(File file) {
        try (InputStream in = new FileInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return hex(md.digest());
        } catch (Exception e) {
            return "";
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private static int pickFreeLoopbackPort() throws IOException {
        try (ServerSocket socket = new ServerSocket()) {
            socket.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 1);
            return socket.getLocalPort();
        }
    }

    private static boolean waitListening(int port, long timeoutMs) throws InterruptedException {
        long end = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < end) {
            try (Socket probe = new Socket()) {
                probe.connect(new InetSocketAddress("127.0.0.1", port), 250);
                return true;
            } catch (IOException ignored) {
            }
            Thread.sleep(250);
        }
        return false;
    }

    private static String clip(String s, int max) {
        if (s == null) return "";
        String t = s.replace('\n', ' ').replace('\r', ' ').trim();
        return t.length() <= max ? t : t.substring(0, max) + "…";
    }

    private static void logLine(LogSink log, String message) {
        if (log != null && message != null) log.line(message);
    }
}
