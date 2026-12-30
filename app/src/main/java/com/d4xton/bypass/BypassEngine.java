package com.d4xton.bypass;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.IntSupplier;

import io.github.muntashirakon.adb.AdbAuthenticationFailedException;
import io.github.muntashirakon.adb.AdbPairingRequiredException;

/**
 * Sequentially runs all ADB, Frida server and injection work on one worker thread.
 */
final class BypassEngine {
    private static final String TAG = "D4xtonEngine";
    private static final long ROOT_TIMEOUT_MS = 20000;

    interface ConnectionCallback {
        void onResult(ConnectionResult result);
    }

    interface PidCallback {
        void onPid(int pid);
    }

    interface BypassCallback {
        void onResult(BypassResult result);
    }

    interface ProgressListener {
        void onStage(String text);

        void onLog(String text);
    }

    interface SuCallback {
        void onResult(SuManager.Result result);
    }

    interface FridaStatusCallback {
        void onResult(boolean connected, boolean installed, String error);
    }

    interface FridaInstallCallback {
        void onResult(boolean ok, String message);
    }

    static final class ConnectionResult {
        final boolean ok;
        final boolean paired;
        final String host;
        final int connectPort;
        final String rootMode;
        final String kind;
        final String title;
        final String body;

        private ConnectionResult(boolean ok, boolean paired, String host, int connectPort,
                                 String rootMode, String kind, String title, String body) {
            this.ok = ok;
            this.paired = paired;
            this.host = host;
            this.connectPort = connectPort;
            this.rootMode = rootMode;
            this.kind = kind;
            this.title = title;
            this.body = body;
        }

        static ConnectionResult success(String host, int connectPort, String rootMode) {
            return new ConnectionResult(true, true, host, connectPort, rootMode, null, null, null);
        }

        static ConnectionResult fail(boolean paired, String kind, String title, String body) {
            return new ConnectionResult(false, paired, null, -1, null, kind, title, body);
        }
    }

    static final class BypassResult {
        final boolean ok;
        final int pid;
        final String mode;
        final String kind;
        final String title;
        final String body;

        private BypassResult(boolean ok, int pid, String mode, String kind, String title, String body) {
            this.ok = ok;
            this.pid = pid;
            this.mode = mode;
            this.kind = kind;
            this.title = title;
            this.body = body;
        }

        static BypassResult success(int pid, String mode) {
            return new BypassResult(true, pid, mode, null, null, null);
        }

        static BypassResult fail(String kind, String title, String body) {
            return new BypassResult(false, 0, null, kind, title, body);
        }
    }

    private final Context appContext;
    private final AdbManager adb;
    private final FridaController frida;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "d4xton-engine");
        t.setDaemon(true);
        return t;
    });

    BypassEngine(Context context) throws Exception {
        appContext = context.getApplicationContext();
        adb = AdbManager.get(appContext);
        frida = FridaController.get(appContext);
    }

    void pairAndConnect(final String host, final int pairPort, final String code,
                        final int manualConnectPort, final IntSupplier discoveredConnectPort,
                        final ConnectionCallback callback) {
        executor.execute(() -> {
            boolean paired = false;
            if (pairPort > 0 && code != null && !code.isEmpty()) {
                try {
                    adb.disconnectSession();
                    log("Pairing with " + host + ":" + pairPort + "…");
                    adb.pairDevice(host, pairPort, code);
                    paired = true;
                    log("Pairing accepted by the headset.");
                } catch (Exception e) {
                    Log.w(TAG, "Pairing failed", e);
                    postConnection(callback, ConnectionResult.fail(false, "pair_failed",
                            "Pairing failed",
                            "The pairing code or pairing port did not work, or the pairing dialog closed. "
                                    + "Open \"Pair device with wireless debugging\" again, enter the new code and pairing port, "
                                    + "then try again quickly. Details: " + safeMessage(e)));
                    return;
                }
            }

            int connectPort = manualConnectPort;
            if (connectPort <= 0 && discoveredConnectPort != null) {
                long waitMs = paired ? 6500 : 2500;
                long until = SystemClock.uptimeMillis() + waitMs;
                while (connectPort <= 0 && SystemClock.uptimeMillis() < until) {
                    connectPort = discoveredConnectPort.getAsInt();
                    if (connectPort > 0) break;
                    try {
                        Thread.sleep(150);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }

            if (connectPort <= 0) {
                if (paired) {
                    postConnection(callback, ConnectionResult.fail(true, "paired_no_port",
                            "Paired — one more step",
                            "Pairing worked. Enter the Connect port shown on the main Wireless debugging screen, then tap Connect."));
                } else {
                    postConnection(callback, ConnectionResult.fail(false, "connect_port_missing",
                            "Connect port needed",
                            "Enter the pairing port and 6-digit code, or enter the Connect port from the main Wireless debugging screen."));
                }
                return;
            }
            connectAndProbe(host, connectPort, paired, callback);
        });
    }

    void connectOnly(final String host, final int connectPort, final ConnectionCallback callback) {
        executor.execute(() -> {
            if (connectPort <= 0) {
                postConnection(callback, ConnectionResult.fail(false, "connect_port_missing",
                        "Connect port needed",
                        "Enter the Connect port from the main Wireless debugging screen."));
                return;
            }
            if (!adb.isSessionConnected()) log("Connecting to " + host + ":" + connectPort + "…");
            connectAndProbe(host, connectPort, false, callback);
        });
    }

    private void connectAndProbe(String host, int connectPort, boolean pairedThisRun,
                                 ConnectionCallback callback) {
        Exception lastConnect = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                adb.connectSession(host, connectPort);
                lastConnect = null;
                break;
            } catch (AdbPairingRequiredException | AdbAuthenticationFailedException e) {
                postConnection(callback, ConnectionResult.fail(pairedThisRun, "pairing_required",
                        "Pairing needed",
                        "The headset does not trust this app's key for that port. Open \"Pair device with wireless debugging\", "
                                + "enter the new pairing port and 6-digit code, then tap Pair & Connect."));
                return;
            } catch (Exception e) {
                lastConnect = e;
                if (attempt < 2) {
                    try {
                        Thread.sleep(550);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }
        if (lastConnect != null || !adb.isSessionConnected()) {
            Log.w(TAG, "Connect failed", lastConnect);
            adb.disconnectSession();
            postConnection(callback, ConnectionResult.fail(pairedThisRun, "connect_failed",
                    "Could not connect",
                    "The connect port (" + connectPort + ") did not answer. Keep Wireless debugging on, enter the Connect port "
                            + "shown on its main screen, then tap Connect again. Details: " + safeMessage(lastConnect)));
            return;
        }

        log("ADB connected. Checking root…");
        AdbManager.RootProbe probe = adb.detectRoot(ROOT_TIMEOUT_MS);
        if (!probe.ok) {
            adb.disconnectSession();
            String detail = probe.detail == null ? "" : probe.detail.trim();
            if (detail.length() > 220) detail = detail.substring(detail.length() - 220);
            postConnection(callback, ConnectionResult.fail(pairedThisRun, "root_denied",
                    "Root access needed",
                    "ADB connected, but root was not granted. Approve the root request on the headset (or check your root manager), "
                            + "then tap Connect and try again." + (detail.isEmpty() ? "" : " Details: " + detail)));
            return;
        }
        log("Root confirmed (" + probe.mode + ").");
        FridaServerManager.prepareAfterConnect(appContext, adb, this::log);
        postConnection(callback, ConnectionResult.success(host, connectPort, probe.mode));
    }

    void disconnect(final Runnable callback) {
        executor.execute(() -> {
            adb.disconnectSession();
            if (callback != null) main.post(callback);
        });
    }

    /** Asks the headset root manager for SuperUser access for this app itself. */
    void checkSu(final SuCallback callback) {
        executor.execute(() -> {
            SuManager.Result result = SuManager.check(25000);
            main.post(() -> callback.onResult(result));
        });
    }

    /** Checks whether the verified Frida server binary is installed in user storage. */
    void checkFridaStatus(final FridaStatusCallback callback) {
        executor.execute(() -> {
            boolean connected = adb.isSessionConnected() && adb.getRootMode() != null;
            boolean installed = false;
            String error = null;
            if (connected) {
                try {
                    installed = FridaServerManager.isFridaInstalled(adb);
                } catch (Exception e) {
                    error = safeMessage(e);
                }
            }
            final boolean fConnected = connected;
            final boolean fInstalled = installed;
            final String fError = error;
            main.post(() -> callback.onResult(fConnected, fInstalled, fError));
        });
    }

    /** Installs (or refreshes) the bundled Frida server without starting it. */
    void installFrida(final ProgressListener listener, final FridaInstallCallback callback) {
        executor.execute(() -> {
            try {
                if (!adb.isSessionConnected() || adb.getRootMode() == null) {
                    main.post(() -> callback.onResult(false, "Connect on the Connect tab first."));
                    return;
                }
                SuManager.Result su = SuManager.check(25000);
                if (!su.granted) {
                    main.post(() -> callback.onResult(false, SuManager.SHORT_ERROR));
                    return;
                }
                if (listener != null) listener.onLog("Installing Frida server…");
                FridaServerManager.installFrida(appContext, adb, listener == null ? null : listener::onLog);
                main.post(() -> callback.onResult(true, null));
            } catch (Exception e) {
                Log.w(TAG, "installFrida failed", e);
                main.post(() -> callback.onResult(false, safeMessage(e)));
            }
        });
    }

    void checkRunning(final String pkg, final PidCallback callback) {
        executor.execute(() -> {
            int pid = adb.pidOf(pkg);
            main.post(() -> callback.onPid(pid));
        });
    }

    void runBypass(final String pkg, final boolean restart,
                   final ProgressListener listener, final BypassCallback callback) {
        executor.execute(() -> {
            int port = -1;
            try {
                if (!AdbManager.isValidPackage(pkg)) {
                    postBypass(callback, BypassResult.fail("bypass_failed", "Invalid game",
                            "That package name is not valid."));
                    return;
                }
                if (!adb.isSessionConnected()) {
                    postBypass(callback, BypassResult.fail("adb_gone", "ADB disconnected",
                            "The ADB connection was lost. Pair or connect again, then run the bypass."));
                    return;
                }
                if (adb.getRootMode() == null) {
                    AdbManager.RootProbe probe = adb.detectRoot(ROOT_TIMEOUT_MS);
                    if (!probe.ok) {
                        adb.disconnectSession();
                        postBypass(callback, BypassResult.fail("root_denied", "Root access needed",
                                "Root no longer available. Approve the root request on the headset, then pair or connect again."));
                        return;
                    }
                }

                // The app itself must hold SuperUser access before any game is protected.
                emitStage(listener, "Checking SuperUser access…");
                SuManager.Result su = SuManager.check(25000);
                if (!su.granted) {
                    postBypass(callback, BypassResult.fail("su_denied", "SuperUser needed",
                            SuManager.SHORT_ERROR));
                    return;
                }

                emitStage(listener, "Checking game login services…");
                preflightDeviceFixes(listener);

                if (restart) {
                    emitStage(listener, "Closing running game…");
                    adb.forceStop(pkg);
                    // Wait until the old process is gone so Frida spawns a fresh one with the agent
                    // loaded before the game's startup root checks.
                    for (int i = 0; i < 30 && adb.pidOf(pkg) > 0; i++) {
                        Thread.sleep(150);
                    }
                    if (adb.pidOf(pkg) > 0) {
                        adb.forceStop(pkg);
                        for (int i = 0; i < 15 && adb.pidOf(pkg) > 0; i++) {
                            Thread.sleep(150);
                        }
                    }
                }

                emitStage(listener, "Preparing Frida server…");
                port = FridaServerManager.startServer(appContext, adb, listener::onLog);

                emitStage(listener, "Injecting root hiding…");
                FridaController.ProbeResult probe = frida.probeBlocking(port);
                if (!probe.ok) {
                    String body = probe.error != null ? probe.error.body : "Frida did not answer on its loopback port.";
                    postBypass(callback, BypassResult.fail("frida_failed",
                            probe.error != null ? probe.error.title : "Frida did not start", body));
                    return;
                }

                FridaController.ProtectResult result = frida.protectBlocking(port, pkg);
                if (!result.ok) {
                    String body = result.error != null ? result.error.body : "Frida could not inject the agent.";
                    postBypass(callback, BypassResult.fail(
                            result.error != null ? result.error.kind : "inject_failed",
                            result.error != null ? result.error.title : "Injection failed", body));
                    return;
                }

                emitStage(listener, "Launched with root hiding.");
                postBypass(callback, BypassResult.success(result.pid, result.mode));
            } catch (Exception e) {
                Log.w(TAG, "Bypass failed", e);
                boolean adbGone = !adb.isSessionConnected();
                if (adbGone) {
                    postBypass(callback, BypassResult.fail("adb_gone", "ADB disconnected",
                            "The ADB connection was lost during the bypass. Pair or connect again, then try again."));
                } else {
                    postBypass(callback, BypassResult.fail("bypass_failed", "Bypass failed",
                            safeMessage(e)));
                }
            } finally {
                if (port > 0) {
                    FridaServerManager.stopServer(appContext, adb, listener::onLog);
                }
            }
        });
    }

    // Fixes two common login blockers for online games: a wrong clock (automatic time off) and a
    // tweak that blocks Meta's Companion Server. This changes one setting and removes one bind
    // mount; it never writes to a system partition.
    private void preflightDeviceFixes(ProgressListener listener) {
        try {
            AdbManager.RootResult time = adb.runRoot(
                    "t=$(settings get global auto_time 2>/dev/null); "
                            + "if [ \"$t\" != \"1\" ]; then "
                            + "settings put global auto_time 1 2>/dev/null && echo D4X_AUTOTIME_FIXED; "
                            + "fi", 6000);
            if (time.ok && time.output.contains("D4X_AUTOTIME_FIXED")) {
                log("Automatic date & time was off; turned it on");
                if (listener != null) {
                    listener.onLog("Automatic date & time was off. Turned it on so game logins work.");
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "auto_time check failed: " + safeMessage(e));
        }
        try {
            AdbManager.RootResult meta = adb.runRoot(
                    "if umount /system_ext/priv-app/CompanionServer/CompanionServer.apk 2>/dev/null; then echo D4X_UNMASKED_META; fi; "
                            + "pm enable --user 0 com.oculus.companion.server >/dev/null 2>&1; true", 6000);
            if (meta.ok && meta.output.contains("D4X_UNMASKED_META")) {
                log("Removed a bind mount that blocked Meta Companion Server");
                if (listener != null) {
                    listener.onLog("A tweak was blocking Meta's Companion Server. Restored it for game logins.");
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Companion Server check failed: " + safeMessage(e));
        }
    }

    void shutdown() {
        executor.shutdown();
    }

    private void log(String message) {
        Log.i(TAG, message);
    }

    private void postConnection(ConnectionCallback callback, ConnectionResult result) {
        main.post(() -> callback.onResult(result));
    }

    private void postBypass(BypassCallback callback, BypassResult result) {
        main.post(() -> callback.onResult(result));
    }

    private void emitStage(ProgressListener listener, String text) {
        if (listener != null) listener.onStage(text);
    }

    private static String safeMessage(Throwable t) {
        if (t == null) return "unknown error";
        String m = t.getMessage();
        return (m == null || m.isEmpty()) ? t.getClass().getSimpleName() : m;
    }
}
