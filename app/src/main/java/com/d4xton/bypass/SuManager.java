package com.d4xton.bypass;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * Requests SuperUser access for this app itself. Root managers such as SukiSU Nova, KernelSU
 * and Magisk show their normal grant prompt for D4xton's Bypass when this runs.
 */
final class SuManager {
    static final String SHORT_ERROR =
            "ERROR: SU not granted! Allow \"D4xton's Bypass\" in SukiSU Nova / Magisk.";

    static final class Result {
        final boolean granted;
        final String detail;

        Result(boolean granted, String detail) {
            this.granted = granted;
            this.detail = detail == null ? "" : detail;
        }
    }

    private SuManager() {
    }

    static Result check(long timeoutMs) {
        Process process = null;
        try {
            Process started = new ProcessBuilder("/system/bin/sh", "-c", "su -c 'id -u' 2>&1")
                    .redirectErrorStream(true)
                    .start();
            process = started;
            final ByteArrayOutputStream out = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                byte[] buffer = new byte[1024];
                try (InputStream in = started.getInputStream()) {
                    int n;
                    while ((n = in.read(buffer)) > 0) {
                        synchronized (out) {
                            if (out.size() < 8192) out.write(buffer, 0, Math.min(n, 8192 - out.size()));
                        }
                    }
                } catch (Exception ignored) {
                }
            }, "d4xton-su-read");
            reader.setDaemon(true);
            reader.start();

            boolean finished = started.waitFor(Math.max(timeoutMs, 1000), TimeUnit.MILLISECONDS);
            if (!finished) {
                started.destroy();
                started.destroyForcibly();
                return new Result(false, "SuperUser request timed out.");
            }
            reader.join(400);
            String text;
            synchronized (out) {
                text = out.toString(StandardCharsets.UTF_8.name()).trim();
            }
            if (hasZeroUid(text)) {
                return new Result(true, text.isEmpty() ? "uid=0" : text);
            }
            return new Result(false, text.isEmpty() ? ("su exit code " + started.exitValue()) : text);
        } catch (Exception e) {
            if (process != null) {
                try {
                    process.destroy();
                } catch (Exception ignored) {
                }
            }
            String message = e.getMessage();
            return new Result(false, message == null || message.isEmpty() ? e.getClass().getSimpleName() : message);
        }
    }

    private static boolean hasZeroUid(String output) {
        if (output == null) return false;
        for (String line : output.split("\\r?\\n")) {
            String t = line.trim();
            if (t.equals("0") || t.equals("uid=0") || t.startsWith("uid=0(")) return true;
        }
        return false;
    }
}
