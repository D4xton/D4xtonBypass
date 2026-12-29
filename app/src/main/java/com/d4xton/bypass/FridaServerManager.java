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
 * Owns the bundled frida-server. The compressed server travels inside the APK, is unpacked to
 * app cache, copied over ADB to /data/local/tmp/d4xton (normal user storage), started on a
 * random loopback port as root, and stopped with its own PID after injection.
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

    interface LogSink {
        void line(String message);
    }

    private static final String KILL_CMD =
            "p=$(cat " + AdbManager.REMOTE_FRIDA_PID + " 2>/dev/null); " +
                    "if [ -n \"$p\" ] && grep -qa d4xton /proc/$p/cmdline 2>/dev/null; then " +
                    "kill \"$p\" 2>/dev/null; sleep 0.2; kill -9 \"$p\" 2>/dev/null; fi; " +
                    "rm -f " + AdbManager.REMOTE_FRIDA_PID;

    private FridaServerManager() {
    }

    /**
     * Makes sure the server is present in user storage and starts it. Returns the loopback port.
     * Callers must call stopServer(port) in a finally block once a port has been returned.
     */
    static int startServer(Context context, AdbManager adb, LogSink log) throws Exception {
        if (adb.getRootMode() == null) {
            throw new IOException("Root access is not ready. Pair and connect again.");
        }

        File local = ensureLocalBinary(context);
        logLine(log, "Checking Frida server in user storage…");
        if (!adb.ensureWorkDir()) {
            throw new IOException("Could not create /data/local/tmp/d4xton.");
        }

        String remoteSha = adb.remoteSha256(AdbManager.REMOTE_FRIDA);
        if (!EXPECTED_SHA256.equalsIgnoreCase(remoteSha)) {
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
            logLine(log, "Frida server copy verified.");
        }

        try {
            adb.runRoot(KILL_CMD, 6000);
        } catch (Exception ignored) {
        }

        Exception lastError = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            int port = pickFreeLoopbackPort();
            logLine(log, "Starting Frida server on loopback port " + port + "…");
            // Start in a new session with no controlling terminal. Otherwise, closing the ADB
            // shell stream can send SIGHUP to the server and kill it right after launch.
            String startCmd = "setsid sh -c 'echo $$ > " + AdbManager.REMOTE_FRIDA_PID
                    + "; exec " + AdbManager.REMOTE_FRIDA + " -l 127.0.0.1:" + port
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
                adb.runRoot(KILL_CMD, 5000);
            } catch (Exception ignored) {
            }
        }
        throw lastError != null ? lastError : new IOException("Frida server did not start.");
    }

    static void stopServer(AdbManager adb, LogSink log) {
        try {
            AdbManager.RootResult rr = adb.runRoot(KILL_CMD, 6000);
            if (rr.ok) {
                logLine(log, "Frida server stopped. Agent stays in the game process.");
            } else {
                logLine(log, "Note: Frida server stop returned " + rr.code + ".");
            }
        } catch (Exception e) {
            Log.d(TAG, "stopServer: " + e.getMessage());
        }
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
        String t = s.replace('\n', ' ').replace('\r', ' ').trim();
        return t.length() <= max ? t : t.substring(0, max) + "…";
    }

    private static void logLine(LogSink log, String message) {
        if (log != null) log.line(message);
    }
}
