package com.d4xton.bypass;

import android.content.Context;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Blocking bridge to the statically linked Frida Core client (17.32.1).
 * All methods must be called from BypassEngine's worker thread.
 */
final class FridaController {
    static final String TAG = "D4xtonBypass";
    private static final int MAX_AGENT_BYTES = 8 * 1024 * 1024;
    private static final FridaController INSTANCE = new FridaController();

    static FridaController get(Context context) {
        INSTANCE.appContext = context.getApplicationContext();
        return INSTANCE;
    }

    static final class FriendlyError {
        final String title;
        final String body;
        final String kind;

        FriendlyError(String title, String body, String kind) {
            this.title = title;
            this.body = body;
            this.kind = kind;
        }
    }

    static final class ProbeResult {
        final boolean ok;
        final List<AppEntry> apps;
        final FriendlyError error;

        ProbeResult(boolean ok, List<AppEntry> apps, FriendlyError error) {
            this.ok = ok;
            this.apps = apps;
            this.error = error;
        }
    }

    static final class ProtectResult {
        final boolean ok;
        final int pid;
        final String mode;
        final FriendlyError error;

        ProtectResult(boolean ok, int pid, String mode, FriendlyError error) {
            this.ok = ok;
            this.pid = pid;
            this.mode = mode;
            this.error = error;
        }
    }

    private volatile Context appContext;
    private volatile byte[] agentBytes;

    private FridaController() {
    }

    ProbeResult probeBlocking(int port) {
        String address = "127.0.0.1:" + port;
        try {
            byte[] raw = FridaNative.nativeListApps(address);
            return parseList(raw);
        } catch (Throwable t) {
            Log.e(TAG, "probe failed", t);
            return new ProbeResult(false, null, new FriendlyError(
                    "Frida did not start",
                    "The bundled Frida client could not talk to its server. Make sure this APK runs on an arm64 Quest 2, 3, or 3S. Details: " + safeMessage(t),
                    "frida"));
        }
    }

    ProtectResult protectBlocking(int port, String packageName) {
        String address = "127.0.0.1:" + port;
        try {
            byte[] agent = loadAgentBytes();
            if (agent == null) {
                return new ProtectResult(false, 0, null, new FriendlyError(
                        "Protection failed",
                        "The root-hiding agent is missing from this build. Reinstall D4xton's Bypass.",
                        "frida"));
            }
            byte[] raw = FridaNative.nativeProtect(address, packageName, agent);
            return parseProtect(raw);
        } catch (Throwable t) {
            Log.e(TAG, "protect failed", t);
            return new ProtectResult(false, 0, null, new FriendlyError(
                    "Injection failed",
                    "D4xton's Bypass could not start the game with its hiding agent. Details: " + safeMessage(t),
                    "frida"));
        }
    }

    private byte[] loadAgentBytes() {
        byte[] cached = agentBytes;
        if (cached != null) return cached;
        Context ctx = appContext;
        if (ctx == null) return null;
        synchronized (this) {
            if (agentBytes != null) return agentBytes;
            try (InputStream in = ctx.getAssets().open("agent.js");
                 ByteArrayOutputStream out = new ByteArrayOutputStream(900_000)) {
                byte[] buffer = new byte[16_384];
                int total = 0;
                int n;
                while ((n = in.read(buffer)) > 0) {
                    total += n;
                    if (total > MAX_AGENT_BYTES) return null;
                    out.write(buffer, 0, n);
                }
                if (total == 0) return null;
                agentBytes = out.toByteArray();
                return agentBytes;
            } catch (Exception e) {
                Log.e(TAG, "Could not read agent.js", e);
                return null;
            }
        }
    }

    private ProbeResult parseList(byte[] raw) {
        if (raw == null) {
            return new ProbeResult(false, null, new FriendlyError(
                    "Frida did not answer",
                    "The Frida server returned no data. Try the bypass again.",
                    "frida"));
        }
        try {
            JSONObject root = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            if (!root.optBoolean("ok", false)) {
                String stage = root.optString("stage", "probe");
                String error = root.optString("error", "Unknown error");
                Log.w(TAG, "native probe error [" + stage + "]: " + error);
                return new ProbeResult(false, null, friendlyError(stage, error, false));
            }
            JSONArray array = root.optJSONArray("apps");
            List<AppEntry> apps = new ArrayList<>();
            if (array != null) {
                for (int i = 0; i < array.length(); i++) {
                    JSONObject obj = array.optJSONObject(i);
                    if (obj == null) continue;
                    String id = obj.optString("id", "");
                    if (id.isEmpty()) continue;
                    apps.add(new AppEntry(id, obj.optString("name", id), obj.optInt("uid", -1), obj.optInt("pid", 0), null, false));
                }
            }
            return new ProbeResult(true, apps, null);
        } catch (Exception e) {
            Log.e(TAG, "Invalid probe response", e);
            return new ProbeResult(false, null, new FriendlyError(
                    "Frida did not answer",
                    "The Frida server sent an unreadable reply. Try the bypass again.",
                    "frida"));
        }
    }

    private ProtectResult parseProtect(byte[] raw) {
        if (raw == null) {
            return new ProtectResult(false, 0, null, new FriendlyError(
                    "Injection failed", "The Frida client returned no data. Try the bypass again.", "frida"));
        }
        try {
            JSONObject root = new JSONObject(new String(raw, StandardCharsets.UTF_8));
            if (!root.optBoolean("ok", false)) {
                String stage = root.optString("stage", "protect");
                String error = root.optString("error", "Unknown error");
                Log.w(TAG, "native protect error [" + stage + "]: " + error);
                return new ProtectResult(false, 0, null, friendlyError(stage, error, true));
            }
            int pid = root.optInt("pid", 0);
            String mode = root.optString("mode", "launched");
            if (pid <= 0) {
                return new ProtectResult(false, 0, null, new FriendlyError(
                        "Game did not start",
                        "Frida could not launch the selected game. Close it, then try again.",
                        "target"));
            }
            return new ProtectResult(true, pid, mode, null);
        } catch (Exception e) {
            Log.e(TAG, "Invalid protect response", e);
            return new ProtectResult(false, 0, null, new FriendlyError(
                    "Injection failed", "Could not read Frida's reply. Try the bypass again.", "frida"));
        }
    }

    private FriendlyError friendlyError(String stage, String raw, boolean protecting) {
        String lower = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        if (containsAny(lower, "major", "minor", "version", "unable to communicate", "protocol",
                "handshake", "incompatible", "not compatible")) {
            return new FriendlyError(
                    "Frida version mismatch",
                    "The Frida server on the headset is not version " + BuildConfig.FRIDA_VERSION
                            + ". Stop any old frida-server, then run the bypass again so D4xton's Bypass can start its own.",
                    "version");
        }
        if (containsAny(lower, "permission denied", "operation not permitted", "not permitted", "zygote",
                "ptrace", "root required", "must be root")) {
            return new FriendlyError(
                    "Frida needs root",
                    "The headset did not let Frida start the game with root. Approve the root request on the headset, then run the bypass again.",
                    "root");
        }
        if (containsAny(lower, "connection refused", "unable to connect", "could not connect",
                "connection reset", "broken pipe", "timed out", "timeout", "socket", "eof", "not connected")) {
            return new FriendlyError(
                    "Frida server not reachable",
                    "The temporary Frida server stopped before injection finished. Run the bypass again.",
                    "server");
        }
        if (containsAny(lower, "unable to find process", "process not found", "no such process", "exited")) {
            return new FriendlyError(
                    "Game did not stay open",
                    "The game closed before root hiding finished. If the game detects root at startup, keep the game closed and tap Run Anti-Root Bypass again.",
                    "target");
        }
        if (containsAny(lower, "failed to spawn", "unable to find application", "not installed", "activity not found")) {
            return new FriendlyError(
                    "Could not launch game",
                    "Frida could not start the selected game. Reinstall the game, close it, then try again.",
                    "target");
        }
        if (containsAny(lower, "eternalize", "not supported", "not implemented")) {
            return new FriendlyError(
                    "Frida error",
                    "This frida-server build does not support keeping the agent loaded. Reinstall D4xton's Bypass.",
                    "version");
        }
        return new FriendlyError(
                protecting ? "Injection failed" : "Frida did not answer",
                "D4xton's Bypass could not finish the Frida step. Details: "
                        + (raw == null || raw.isEmpty() ? "unknown error" : raw),
                "unknown");
    }

    private static boolean containsAny(String haystack, String... needles) {
        for (String needle : needles) {
            if (haystack.contains(needle)) return true;
        }
        return false;
    }

    private static String safeMessage(Throwable t) {
        String message = t.getMessage();
        return (message == null || message.isEmpty()) ? t.getClass().getSimpleName() : message;
    }
}
