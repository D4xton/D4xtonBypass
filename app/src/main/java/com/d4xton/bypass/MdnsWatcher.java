package com.d4xton.bypass;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import androidx.annotation.Nullable;

import java.net.InetAddress;

import io.github.muntashirakon.adb.android.AdbMdns;

/**
 * Watches the two DNS-SD services that Android Wireless Debugging advertises. Ports fill in
 * automatically when the system shows them; the user can always type them by hand.
 */
final class MdnsWatcher {
    interface Listener {
        void onPairingPort(@Nullable String host, int port);

        void onConnectPort(@Nullable String host, int port);
    }

    private static final String TAG = "D4xtonMdns";

    private final Context context;
    private final Listener listener;
    private final Handler main = new Handler(Looper.getMainLooper());
    private AdbMdns pairing;
    private AdbMdns connect;
    private boolean running;

    MdnsWatcher(Context context, Listener listener) {
        this.context = context.getApplicationContext();
        this.listener = listener;
    }

    synchronized void start() {
        if (running) return;
        running = true;
        try {
            pairing = new AdbMdns(context, AdbMdns.SERVICE_TYPE_TLS_PAIRING, (address, port) -> {
                if (!running || port <= 0) return;
                String host = address == null ? null : address.getHostAddress();
                main.post(() -> listener.onPairingPort(host, port));
            });
            pairing.start();
        } catch (Throwable t) {
            Log.d(TAG, "pairing discovery unavailable: " + t.getMessage());
            pairing = null;
        }
        try {
            connect = new AdbMdns(context, AdbMdns.SERVICE_TYPE_TLS_CONNECT, (address, port) -> {
                if (!running || port <= 0) return;
                String host = address == null ? null : address.getHostAddress();
                main.post(() -> listener.onConnectPort(host, port));
            });
            connect.start();
        } catch (Throwable t) {
            Log.d(TAG, "connect discovery unavailable: " + t.getMessage());
            connect = null;
        }
    }

    synchronized void stop() {
        running = false;
        if (pairing != null) {
            try {
                pairing.stop();
            } catch (Throwable ignored) {
            }
            pairing = null;
        }
        if (connect != null) {
            try {
                connect.stop();
            } catch (Throwable ignored) {
            }
            connect = null;
        }
    }
}
