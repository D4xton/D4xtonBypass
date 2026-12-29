package com.d4xton.bypass;

import androidx.annotation.NonNull;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import io.github.muntashirakon.adb.AbsAdbConnectionManager;
import io.github.muntashirakon.adb.AdbStream;

/**
 * Copies the bundled Frida server over the already paired ADB connection using the plain shell
 * service as a binary pipe. The command reads exactly the expected number of bytes and then
 * prints a marker, so closing the stream cannot truncate the file.
 */
final class SyncClient {
    private static final int CHUNK = 32 * 1024;
    private static final String DONE_MARKER = "__D4X_PUSH_DONE__";
    private static final long FINISH_TIMEOUT_MS = 20_000;

    private SyncClient() {
    }

    static void pushFile(@NonNull AbsAdbConnectionManager adb, @NonNull String remotePath,
                         @NonNull File file) throws Exception {
        if (!remotePath.startsWith(AdbManager.WORK_DIR + "/")) {
            throw new IllegalArgumentException("Refusing to push outside the app work directory");
        }
        long length = file.length();
        if (length <= 0) throw new IOException("The Frida server file is empty.");
        String command = "head -c " + length + " > " + remotePath + "; echo " + DONE_MARKER;
        AdbStream stream = adb.openStream("shell:" + command);
        try {
            long sent = 0;
            try (InputStream fis = new FileInputStream(file)) {
                byte[] buffer = new byte[CHUNK];
                int n;
                while ((n = fis.read(buffer)) > 0) {
                    stream.write(buffer, 0, n);
                    sent += n;
                }
            }
            if (sent != length) {
                throw new IOException("Could not read the whole Frida server file.");
            }
            String output = readResult(stream, FINISH_TIMEOUT_MS);
            if (!output.contains(DONE_MARKER)) {
                String detail = output.trim();
                throw new IOException("The Frida server copy did not finish on the headset."
                        + (detail.isEmpty() ? "" : " Details: " + detail));
            }
        } finally {
            try {
                stream.close();
            } catch (Exception ignored) {
            }
        }
    }

    private static String readResult(AdbStream stream, long timeoutMs) throws Exception {
        final InputStream in = stream.openInputStream();
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final CountDownLatch done = new CountDownLatch(1);
        Thread reader = new Thread(() -> {
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = in.read(buf)) > 0) {
                    synchronized (out) {
                        if (out.size() < 65536) out.write(buf, 0, Math.min(n, 65536 - out.size()));
                    }
                }
            } catch (Exception ignored) {
            } finally {
                done.countDown();
            }
        }, "d4xton-push-read");
        reader.setDaemon(true);
        reader.start();
        if (!done.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            throw new SocketTimeoutException("The Frida server copy timed out on the headset.");
        }
        synchronized (out) {
            return out.toString(StandardCharsets.UTF_8.name());
        }
    }
}
