package com.d4xton.bypass;

import androidx.annotation.NonNull;

import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import io.github.muntashirakon.adb.AbsAdbConnectionManager;
import io.github.muntashirakon.adb.AdbStream;

/**
 * Minimal ADB sync SEND v1 client for copying the bundled Frida server over the already paired
 * ADB connection. The mode is passed as "path,mode" (legacy SEND v1 format).
 */
final class SyncClient {
    private static final int DATA_MAX = 64 * 1024;

    private SyncClient() {
    }

    static void pushFile(@NonNull AbsAdbConnectionManager adb, @NonNull String remotePath,
                         int mode, @NonNull File file) throws Exception {
        if (!remotePath.startsWith(AdbManager.WORK_DIR + "/")) {
            throw new IllegalArgumentException("Refusing to push outside the app work directory");
        }
        AdbStream stream = adb.openStream("sync:");
        try {
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(stream.openOutputStream(), DATA_MAX));
            DataInputStream in = new DataInputStream(stream.openInputStream());

            byte[] spec = (remotePath + "," + Integer.toString(mode)).getBytes(StandardCharsets.UTF_8);
            out.write("SEND".getBytes(StandardCharsets.US_ASCII));
            out.writeInt(spec.length);
            out.write(spec);
            out.flush();
            readStatus(in);

            byte[] buffer = new byte[DATA_MAX];
            try (InputStream fis = new FileInputStream(file)) {
                int n;
                while ((n = fis.read(buffer)) > 0) {
                    out.write("DATA".getBytes(StandardCharsets.US_ASCII));
                    out.writeInt(n);
                    out.write(buffer, 0, n);
                    out.flush();
                    readStatus(in);
                }
            }

            out.write("DONE".getBytes(StandardCharsets.US_ASCII));
            out.writeInt((int) (file.lastModified() / 1000L));
            out.flush();
            readStatus(in);

            out.write("QUIT".getBytes(StandardCharsets.US_ASCII));
            out.writeInt(0);
            out.flush();
        } finally {
            try {
                stream.close();
            } catch (Exception ignored) {
            }
        }
    }

    private static void readStatus(DataInputStream in) throws IOException {
        byte[] idBytes = new byte[4];
        in.readFully(idBytes);
        String id = new String(idBytes, StandardCharsets.US_ASCII);
        int length = in.readInt();
        if ("OKAY".equals(id)) {
            if (length != 0) in.skipBytes(length);
            return;
        }
        if ("FAIL".equals(id)) {
            String message = "ADB rejected the file";
            if (length > 0 && length < 8192) {
                byte[] msg = new byte[length];
                in.readFully(msg);
                message = new String(msg, StandardCharsets.UTF_8);
            }
            throw new IOException("ADB file transfer failed: " + message);
        }
        throw new IOException("Unexpected ADB sync reply: " + id);
    }
}
