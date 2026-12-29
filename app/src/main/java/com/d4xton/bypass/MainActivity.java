package com.d4xton.bypass;

import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.Log;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.snackbar.Snackbar;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class MainActivity extends AppCompatActivity implements AppListAdapter.OnAppClickListener {
    private static final String PREFS = "d4xton_prefs";
    private static final String PREF_HOST = "host";
    private static final String PREF_CONNECT_PORT = "connect_port";
    private static final String PREF_SELECTED = "selected_pkg";
    private static final String PREF_PAIRED = "paired";
    private static final int MAX_LOG_LINES = 4;

    private BypassEngine engine;
    private ProtectionStore protectionStore;
    private AppListAdapter adapter;
    private MdnsWatcher mdns;
    private SharedPreferences prefs;

    private TextView statusPill;
    private TextView appCount;
    private EditText hostInput;
    private EditText pairPortInput;
    private EditText pairCodeInput;
    private EditText connectPortInput;
    private MaterialButton btnPairConnect;
    private MaterialButton btnDisconnect;
    private MaterialButton btnSettings;
    private MaterialButton btnRun;
    private ImageButton btnRefreshApps;
    private TextView connectedBanner;
    private TextView runHint;
    private TextView logText;
    private ProgressBar progressRun;
    private RecyclerView appList;
    private View emptyState;
    private ImageButton btnHelp;

    private final List<AppEntry> apps = new ArrayList<>();
    private final ArrayDeque<String> logLines = new ArrayDeque<>();
    private final Handler main = new Handler(Looper.getMainLooper());

    private boolean connected;
    private boolean connecting;
    private boolean checkingGame;
    private boolean running;
    private boolean pairedOnce;
    private String rootMode;
    private String selectedPackage;
    private String lastSuccessPackage;
    private volatile int discoveredConnectPort;
    private String lastAutoPair = "";
    private String lastAutoConnect = "";
    private boolean settingText;
    private String initError;
    private String debugAutoRunPackage;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        protectionStore = new ProtectionStore(this);
        try {
            engine = new BypassEngine(this);
        } catch (Exception e) {
            engine = null;
            initError = e.getClass().getSimpleName() + ": " + e.getMessage();
            Log.e("D4xtonBypass", "Engine initialization failed", e);
        }

        statusPill = findViewById(R.id.statusPill);
        appCount = findViewById(R.id.appCount);
        hostInput = findViewById(R.id.hostInput);
        pairPortInput = findViewById(R.id.pairPortInput);
        pairCodeInput = findViewById(R.id.pairCodeInput);
        connectPortInput = findViewById(R.id.connectPortInput);
        btnPairConnect = findViewById(R.id.btnPairConnect);
        btnDisconnect = findViewById(R.id.btnDisconnect);
        btnSettings = findViewById(R.id.btnSettings);
        btnRun = findViewById(R.id.btnRun);
        btnRefreshApps = findViewById(R.id.btnRefreshApps);
        connectedBanner = findViewById(R.id.connectedBanner);
        runHint = findViewById(R.id.runHint);
        logText = findViewById(R.id.logText);
        progressRun = findViewById(R.id.progressRun);
        appList = findViewById(R.id.appList);
        emptyState = findViewById(R.id.emptyState);
        btnHelp = findViewById(R.id.btnHelp);
        logText.setText(R.string.log_empty);

        adapter = new AppListAdapter(this, this);
        appList.setLayoutManager(new LinearLayoutManager(this));
        appList.setItemAnimator(null);
        appList.setHasFixedSize(false);
        appList.setAdapter(adapter);

        String savedHost = prefs.getString(PREF_HOST, "127.0.0.1");
        if (!AdbManager.isValidHost(savedHost)) savedHost = "127.0.0.1";
        String savedPort = prefs.getString(PREF_CONNECT_PORT, "");
        selectedPackage = prefs.getString(PREF_SELECTED, null);
        pairedOnce = prefs.getBoolean(PREF_PAIRED, false) || !savedPort.isEmpty();

        settingText = true;
        hostInput.setText(savedHost);
        connectPortInput.setText(savedPort);
        connectPortInput.setSelection(connectPortInput.getText().length());
        settingText = false;
        if (!savedPort.isEmpty()) lastAutoConnect = savedPort;

        TextWatcher watcher = new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                if (settingText) return;
                if (s == pairPortInput.getEditableText()) lastAutoPair = "";
                if (s == connectPortInput.getEditableText()) lastAutoConnect = "";
                if (s == pairPortInput.getEditableText() || s == pairCodeInput.getEditableText()) updateUi();
            }
        };
        pairPortInput.addTextChangedListener(watcher);
        pairCodeInput.addTextChangedListener(watcher);
        connectPortInput.addTextChangedListener(watcher);

        btnPairConnect.setOnClickListener(v -> onConnectClicked());
        btnDisconnect.setOnClickListener(v -> onDisconnectClicked());
        btnSettings.setOnClickListener(v -> openDeveloperSettings());
        btnRun.setOnClickListener(v -> onRunClicked());
        btnRefreshApps.setOnClickListener(v -> refreshApps());
        btnHelp.setOnClickListener(v -> startActivity(new Intent(this, HelpActivity.class)));

        mdns = new MdnsWatcher(this, new MdnsWatcher.Listener() {
            @Override
            public void onPairingPort(String host, int port) {
                if (connected || running) return;
                autoFill(pairPortInput, true, port);
            }

            @Override
            public void onConnectPort(String host, int port) {
                discoveredConnectPort = port;
                if (connected || running) return;
                autoFill(connectPortInput, false, port);
            }
        });

        loadApps();
        boolean debugAutoPair = false;
        if (BuildConfig.DEBUG) {
            Intent launch = getIntent();
            if (launch != null) {
                int testPairPort = launch.getIntExtra("d4xton_pair_port", 0);
                String testCode = launch.getStringExtra("d4xton_pair_code");
                int testConnectPort = launch.getIntExtra("d4xton_connect_port", 0);
                debugAutoPair = launch.getBooleanExtra("d4xton_auto_pair", false);
                if (testPairPort > 0) {
                    settingText = true;
                    pairPortInput.setText(String.valueOf(testPairPort));
                    settingText = false;
                    lastAutoPair = "";
                }
                if (testCode != null) {
                    settingText = true;
                    pairCodeInput.setText(testCode);
                    settingText = false;
                }
                if (testConnectPort > 0) {
                    settingText = true;
                    connectPortInput.setText(String.valueOf(testConnectPort));
                    connectPortInput.setSelection(connectPortInput.getText().length());
                    settingText = false;
                    lastAutoConnect = String.valueOf(testConnectPort);
                }
                String testRunPkg = launch.getStringExtra("d4xton_run_pkg");
                if (testRunPkg != null && !testRunPkg.isEmpty()) {
                    debugAutoRunPackage = testRunPkg;
                    selectedPackage = testRunPkg;
                    adapter.setSelectedPackage(testRunPkg);
                    prefs.edit().putString(PREF_SELECTED, testRunPkg).apply();
                }
            }
        }
        if (engine == null) {
            setRunHint(getString(R.string.run_hint_disconnected));
            addLog("Initialization failed: " + (initError == null ? "unknown error" : initError));
            updateUi();
        } else if (savedInstanceState == null && pairedOnce && !savedPort.isEmpty()
                && AdbManager.isValidPort(parsePort(savedPort))) {
            autoReconnect(savedHost, parsePort(savedPort));
        } else {
            setRunHint(getString(R.string.run_hint_disconnected));
            updateUi();
        }
        if (debugAutoPair) {
            main.postDelayed(this::onConnectClicked, 800);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (mdns != null && !connected && !running) mdns.start();
        if (connected && engine != null) refreshProtectedStates();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (mdns != null) mdns.stop();
    }

    @Override
    protected void onDestroy() {
        if (mdns != null) mdns.stop();
        if (engine != null && isFinishing()) engine.shutdown();
        super.onDestroy();
    }

    // ---------------------------------------------------------------------
    // Connection flow
    // ---------------------------------------------------------------------

    private void autoReconnect(String host, int port) {
        if (engine == null) return;
        connecting = true;
        addLog(getString(R.string.log_checking_saved_port));
        setRunHint("Reconnecting with the saved connect port…");
        updateUi();
        engine.connectOnly(host, port, result -> {
            connecting = false;
            if (result.ok) {
                handleConnectionSuccess(result);
                return;
            }
            if ("pairing_required".equals(result.kind)) {
                pairedOnce = false;
                savePrefs();
                addLog("The headset needs a fresh pairing.");
                setRunHint("Pairing needed. Open Wireless debugging and enter a new pairing code.");
            } else {
                addLog(getString(R.string.log_reconnect_failed));
                setRunHint("Saved connect port did not answer. Update it or pair again.");
            }
            updateUi();
            if (mdns != null) mdns.start();
        });
    }

    private void onConnectClicked() {
        if (engine == null || connecting || connected || running || checkingGame) return;
        hideKeyboard();

        String host = text(hostInput).trim();
        if (host.isEmpty()) host = "127.0.0.1";
        if (!AdbManager.isValidHost(host)) {
            showFieldError(hostInput, getString(R.string.error_invalid_host));
            return;
        }
        String pairPortStr = text(pairPortInput).trim();
        String code = text(pairCodeInput).trim();
        String connectPortStr = text(connectPortInput).trim();
        boolean hasPairPort = !pairPortStr.isEmpty();
        boolean hasCode = !code.isEmpty();
        boolean hasConnectPort = !connectPortStr.isEmpty();

        int pairPort = 0;
        int connectPort = 0;
        if (hasPairPort || hasCode) {
            if (!hasPairPort || !hasCode) {
                showErrorDialog(getString(R.string.error_pairing_fields_title),
                        getString(R.string.error_need_both_pair_fields));
                return;
            }
            pairPort = parsePort(pairPortStr);
            if (!AdbManager.isValidPort(pairPort)) {
                showFieldError(pairPortInput, getString(R.string.error_invalid_pair_port));
                return;
            }
            if (!AdbManager.isValidCode(code)) {
                showFieldError(pairCodeInput, getString(R.string.error_invalid_code));
                return;
            }
        }
        if (hasConnectPort) {
            connectPort = parsePort(connectPortStr);
            if (!AdbManager.isValidPort(connectPort)) {
                showFieldError(connectPortInput, getString(R.string.error_invalid_connect_port));
                return;
            }
        }
        if (pairPort == 0 && connectPort == 0) {
            if (discoveredConnectPort > 0) {
                connectPort = discoveredConnectPort;
            } else {
                String title = getString(R.string.error_connection_fields_title);
                String body = pairedOnce ? getString(R.string.error_need_connect_port)
                        : getString(R.string.error_need_pair_or_connect);
                showErrorDialog(title, body);
                return;
            }
        }

        final String useHost = host;
        final int usePairPort = pairPort;
        final int useConnectPort = connectPort;
        final String useCode = code;
        if (!AdbManager.isValidHost(useHost)) return;

        connecting = true;
        lastSuccessPackage = null;
        setRunHint(usePairPort > 0 ? "Pairing with headset…" : "Connecting to headset…");
        addLog(usePairPort > 0 ? getString(R.string.log_pairing_started) : getString(R.string.log_connecting_started));
        prefs.edit().putString(PREF_HOST, useHost).apply();
        updateUi();

        engine.pairAndConnect(useHost, usePairPort, useCode, useConnectPort,
                () -> discoveredConnectPort, this::onConnectionResult);
    }

    private void onConnectionResult(BypassEngine.ConnectionResult result) {
        if (isFinishing() || isDestroyed()) return;
        connecting = false;
        if (result.ok) {
            handleConnectionSuccess(result);
            return;
        }

        connected = false;
        rootMode = null;
        if (result.paired) {
            pairedOnce = true;
            clearPairFields();
            if (text(connectPortInput).trim().isEmpty() && discoveredConnectPort > 0) {
                settingText = true;
                lastAutoConnect = String.valueOf(discoveredConnectPort);
                connectPortInput.setText(lastAutoConnect);
                settingText = false;
            }
            savePrefs();
        } else if ("pairing_required".equals(result.kind) || "pair_failed".equals(result.kind)) {
            pairedOnce = false;
            savePrefs();
        }

        addLog("Not connected: " + result.title);
        if ("paired_no_port".equals(result.kind)) {
            setRunHint("Paired. Enter the Connect port, then tap Connect.");
            Snackbar.make(findViewById(R.id.root), R.string.snack_paired_enter_port, Snackbar.LENGTH_LONG).show();
            if (connectPortInput.getText().length() == 0) connectPortInput.requestFocus();
        } else {
            setRunHint("Not connected. " + result.title + ".");
            showErrorWithGuide(result.title, result.body);
        }
        updateUi();
        if (mdns != null) mdns.start();
    }

    private void handleConnectionSuccess(BypassEngine.ConnectionResult result) {
        connected = true;
        pairedOnce = true;
        rootMode = result.rootMode;
        discoveredConnectPort = result.connectPort;
        String portText = String.valueOf(result.connectPort);
        settingText = true;
        pairPortInput.setText("");
        pairCodeInput.setText("");
        if (!portText.equals(text(connectPortInput).trim())) {
            connectPortInput.setText(portText);
        }
        connectPortInput.setSelection(connectPortInput.getText().length());
        settingText = false;
        lastAutoPair = "";
        lastAutoConnect = portText;
        savePrefs();
        if (mdns != null) mdns.stop();
        addLog(getString(R.string.log_connected_mode, rootModeLabel(result.rootMode)));
        String label = selectedEntry() != null ? selectedEntry().label : "game";
        setRunHint("Connected. " + label + " selected. Tap Run Anti-Root Bypass.");
        Snackbar.make(findViewById(R.id.root), R.string.snack_connected, Snackbar.LENGTH_LONG).show();
        updateUi();
        refreshProtectedStates();
        if (BuildConfig.DEBUG && debugAutoRunPackage != null) {
            final String pkg = debugAutoRunPackage;
            debugAutoRunPackage = null;
            main.postDelayed(() -> {
                if (!connected || running || checkingGame || connecting) return;
                selectedPackage = pkg;
                adapter.setSelectedPackage(pkg);
                updateUi();
                onRunClicked();
            }, 1500);
        }
    }

    private void onDisconnectClicked() {
        if (engine == null || connecting || running || checkingGame || !connected) return;
        connected = false;
        rootMode = null;
        connecting = true;
        runHint.setText("Disconnecting…");
        updateUi();
        engine.disconnect(() -> {
            connecting = false;
            addLog(getString(R.string.log_disconnected));
            setRunHint("Disconnected. Reconnect to launch another game.");
            updateUi();
            if (mdns != null) mdns.start();
            Snackbar.make(findViewById(R.id.root), R.string.snack_disconnected, Snackbar.LENGTH_SHORT).show();
        });
    }

    private void clearPairFields() {
        settingText = true;
        pairPortInput.setText("");
        pairCodeInput.setText("");
        settingText = false;
        lastAutoPair = "";
    }

    private void autoFill(EditText field, boolean isPairPort, int port) {
        String value = String.valueOf(port);
        String current = text(field).trim();
        String lastAuto = isPairPort ? lastAutoPair : lastAutoConnect;
        if (current.isEmpty() || current.equals(lastAuto)) {
            settingText = true;
            field.setText(value);
            settingText = false;
            if (isPairPort) {
                lastAutoPair = value;
            } else {
                lastAutoConnect = value;
                if (!isPairPort && text(connectPortInput).trim().equals(value)) {
                    // mDNS found the real connect port; update persisted value when connected later.
                }
            }
            if (isPairPort) updateUi();
        }
    }

    // ---------------------------------------------------------------------
    // Games and bypass
    // ---------------------------------------------------------------------

    private void loadApps() {
        List<AppEntry> loaded = InstalledApps.load(this);
        apps.clear();
        apps.addAll(loaded);
        for (AppEntry app : apps) {
            ProtectionStore.Record rec = protectionStore.get(app.packageName);
            if (rec != null) {
                app.protectedFlag = true;
                app.protectedPid = rec.pid;
            }
        }
        AppEntry selected = selectedEntry();
        if (selected == null) {
            AppEntry pick = null;
            for (AppEntry app : apps) {
                if (app.gtagLikely) {
                    pick = app;
                    break;
                }
            }
            if (pick == null && !apps.isEmpty()) pick = apps.get(0);
            selectedPackage = pick == null ? null : pick.packageName;
        }
        adapter.setItems(apps);
        adapter.setSelectedPackage(selectedPackage);
        appList.setVisibility(apps.isEmpty() ? View.GONE : View.VISIBLE);
        emptyState.setVisibility(apps.isEmpty() ? View.VISIBLE : View.GONE);
        appCount.setText(getString(R.string.app_count_format, apps.size()));
    }

    private void refreshApps() {
        if (running || checkingGame || connecting) return;
        loadApps();
        addLog("Game list refreshed.");
        if (connected && engine != null) refreshProtectedStates();
        updateUi();
    }

    private AppEntry selectedEntry() {
        if (selectedPackage == null) return null;
        for (AppEntry app : apps) {
            if (selectedPackage.equals(app.packageName)) return app;
        }
        return null;
    }

    @Override
    public void onAppClick(AppEntry app) {
        if (app == null || running || checkingGame || connecting) return;
        if (app.packageName.equals(selectedPackage)) return;
        selectedPackage = app.packageName;
        lastSuccessPackage = null;
        adapter.setSelectedPackage(selectedPackage);
        prefs.edit().putString(PREF_SELECTED, selectedPackage).apply();
        addLog(getString(R.string.log_selected_format, app.label));
        if (connected) {
            setRunHint(getString(R.string.run_hint_selected_format, app.label));
        }
        updateUi();
    }

    private void onRunClicked() {
        if (engine == null || !connected || connecting || checkingGame || running) return;
        final AppEntry app = selectedEntry();
        if (app == null) {
            showErrorDialog(getString(R.string.error_no_game_title), getString(R.string.error_no_game_body));
            return;
        }
        hideKeyboard();
        checkingGame = true;
        progressRun.setVisibility(View.VISIBLE);
        setRunHint("Checking " + app.label + "…");
        updateUi();

        engine.checkRunning(app.packageName, pid -> {
            if (isFinishing() || isDestroyed()) return;
            if (pid > 0) {
                addLog(getString(R.string.log_game_running_format, app.label));
                updateUi();
                AlertDialog dialog = new MaterialAlertDialogBuilder(this)
                        .setTitle(getString(R.string.running_dialog_title_format, app.label))
                        .setMessage(R.string.running_dialog_body)
                        .setNegativeButton(R.string.action_cancel, (d, w) -> {
                            checkingGame = false;
                            setRunHint(getString(R.string.run_hint_selected_format, app.label));
                            updateUi();
                        })
                        .setPositiveButton(R.string.action_relaunch, (d, w) -> {
                            checkingGame = false;
                            startBypass(app, true);
                        })
                        .setOnCancelListener(d -> {
                            checkingGame = false;
                            updateUi();
                        })
                        .create();
                dialog.show();
                // If checkingGame is true, progressRun is still shown behind the dialog.
                updateUi();
            } else {
                checkingGame = false;
                startBypass(app, false);
            }
        });
    }

    private void startBypass(final AppEntry app, boolean restart) {
        if (engine == null) return;
        running = true;
        checkingGame = false;
        setRunHint("Preparing Frida server…");
        addLog(getString(R.string.log_start_bypass_format, app.label));
        updateUi();

        BypassEngine.ProgressListener listener = new BypassEngine.ProgressListener() {
            @Override
            public void onStage(String text) {
                main.post(() -> {
                    if (running) setRunHint(text);
                });
            }

            @Override
            public void onLog(String text) {
                main.post(() -> addLog(text));
            }
        };

        engine.runBypass(app.packageName, restart, listener, result -> {
            if (isFinishing() || isDestroyed()) return;
            running = false;
            if (result.ok) {
                protectionStore.put(app.packageName, app.label, result.pid, result.mode);
                updateAppProtectedState(app.packageName);
                lastSuccessPackage = app.packageName;
                setRunHint(getString(R.string.run_hint_active_format, app.label));
                addLog(getString(R.string.log_bypass_ok_format, app.label, result.pid));
                Snackbar.make(findViewById(R.id.root), getString(R.string.snack_bypass_ok_format, app.label),
                        Snackbar.LENGTH_LONG).show();
            } else {
                if ("adb_gone".equals(result.kind) || "root_denied".equals(result.kind)) {
                    connected = false;
                    rootMode = null;
                    if (mdns != null) mdns.start();
                }
                setRunHint(getString(R.string.run_hint_failed));
                addLog(getString(R.string.log_bypass_failed, result.body));
                showErrorWithGuide(result.title, result.body);
            }
            updateUi();
        });
    }

    private void refreshProtectedStates() {
        if (engine == null || !connected) return;
        List<ProtectionStore.Record> records = protectionStore.snapshot();
        for (final ProtectionStore.Record rec : records) {
            engine.checkRunning(rec.packageName, pid -> {
                if (isFinishing() || isDestroyed()) return;
                if (pid <= 0 || pid != rec.pid) {
                    protectionStore.remove(rec.packageName, rec.pid);
                    updateAppProtectedState(rec.packageName);
                    if (rec.packageName.equals(lastSuccessPackage)) {
                        lastSuccessPackage = null;
                        if (connected && !running) {
                            AppEntry selected = selectedEntry();
                            if (selected != null) {
                                setRunHint(getString(R.string.run_hint_selected_format, selected.label));
                            }
                        }
                    }
                } else {
                    updateAppProtectedState(rec.packageName);
                }
            });
        }
    }

    private void updateAppProtectedState(String pkg) {
        ProtectionStore.Record rec = protectionStore.get(pkg);
        for (AppEntry app : apps) {
            if (app.packageName.equals(pkg)) {
                app.protectedFlag = rec != null;
                app.protectedPid = rec == null ? 0 : rec.pid;
            }
        }
        adapter.notifyDataSetChanged();
    }

    // ---------------------------------------------------------------------
    // UI helpers
    // ---------------------------------------------------------------------

    private boolean busyNow() {
        return connecting || checkingGame || running;
    }

    private void updateUi() {
        boolean busy = busyNow();
        if (connected) {
            setStatus(getString(R.string.status_connected), R.drawable.bg_pill_online,
                    R.color.accent_green, R.drawable.dot_green);
        } else if (connecting) {
            setStatus(getString(R.string.status_connecting), R.drawable.bg_pill_neutral,
                    R.color.accent_amber, R.drawable.dot_amber);
        } else {
            setStatus(getString(R.string.status_not_connected), R.drawable.bg_pill_offline,
                    R.color.accent_red, R.drawable.dot_red);
        }

        boolean fieldsEnabled = !connected && !busy && engine != null;
        hostInput.setEnabled(fieldsEnabled);
        pairPortInput.setEnabled(fieldsEnabled);
        pairCodeInput.setEnabled(fieldsEnabled);
        connectPortInput.setEnabled(fieldsEnabled);
        btnSettings.setEnabled(fieldsEnabled);

        btnDisconnect.setVisibility(connected ? View.VISIBLE : View.GONE);
        btnDisconnect.setEnabled(connected && !busy && engine != null);

        int purple = ContextCompat.getColor(this, R.color.accent_violet);
        int white = ContextCompat.getColor(this, R.color.ink_on_violet);
        int disabledBg = ContextCompat.getColor(this, R.color.disabled_bg);
        int disabledText = ContextCompat.getColor(this, R.color.disabled_text);
        int cyanSoft = ContextCompat.getColor(this, R.color.accent_cyan_soft);
        int connectingBg = ContextCompat.getColor(this, R.color.accent_violet_deep);

        // Pair / Connect button
        if (connected) {
            btnPairConnect.setEnabled(false);
            btnPairConnect.setText(R.string.btn_connected);
            btnPairConnect.setBackgroundTintList(ColorStateList.valueOf(
                    ContextCompat.getColor(this, R.color.pill_online_bg)));
            btnPairConnect.setTextColor(ColorStateList.valueOf(
                    ContextCompat.getColor(this, R.color.accent_green)));
        } else if (connecting) {
            btnPairConnect.setEnabled(false);
            btnPairConnect.setText(R.string.btn_working);
            btnPairConnect.setBackgroundTintList(ColorStateList.valueOf(connectingBg));
            btnPairConnect.setTextColor(ColorStateList.valueOf(white));
        } else {
            boolean canConnect = engine != null && !running && !checkingGame;
            boolean connectOnly = pairedOnce && text(pairPortInput).trim().isEmpty()
                    && text(pairCodeInput).trim().isEmpty();
            btnPairConnect.setEnabled(canConnect);
            btnPairConnect.setText(connectOnly ? R.string.btn_connect : R.string.btn_pair_connect);
            btnPairConnect.setBackgroundTintList(ColorStateList.valueOf(canConnect ? purple : disabledBg));
            btnPairConnect.setTextColor(ColorStateList.valueOf(canConnect ? white : disabledText));
        }

        connectedBanner.setVisibility(connected ? View.VISIBLE : View.GONE);
        if (connected) {
            connectedBanner.setText(rootMode == null
                    ? getString(R.string.connected_banner)
                    : getString(R.string.connected_banner_format, rootModeLabel(rootMode)));
        }

        // Run button: gray until Connected, purple and enabled once Connected and idle.
        if (running) {
            btnRun.setEnabled(false);
            btnRun.setText(R.string.btn_run_running);
            btnRun.setBackgroundTintList(ColorStateList.valueOf(connectingBg));
            btnRun.setTextColor(ColorStateList.valueOf(white));
        } else if (connected && !connecting && !checkingGame) {
            btnRun.setEnabled(true);
            btnRun.setText(R.string.btn_run);
            btnRun.setBackgroundTintList(ColorStateList.valueOf(purple));
            btnRun.setTextColor(ColorStateList.valueOf(white));
        } else {
            btnRun.setEnabled(false);
            btnRun.setText(R.string.btn_run);
            btnRun.setBackgroundTintList(ColorStateList.valueOf(disabledBg));
            btnRun.setTextColor(ColorStateList.valueOf(disabledText));
        }

        progressRun.setVisibility((running || checkingGame) ? View.VISIBLE : View.GONE);
        btnRefreshApps.setEnabled(!running && !checkingGame && !connecting);
        btnRefreshApps.setAlpha(btnRefreshApps.isEnabled() ? 1f : 0.45f);

        if (!connected && !connecting && !running && engine == null) {
            btnPairConnect.setEnabled(false);
            btnRun.setEnabled(false);
        }
        updateAdapterEnabledState();
    }

    private void updateAdapterEnabledState() {
        float alpha = (running || checkingGame || connecting) ? 0.55f : 1f;
        appList.setAlpha(alpha);
        appList.setClickable(!(running || checkingGame || connecting));
    }

    private void setStatus(CharSequence text, int backgroundRes, int textColorRes, int dotRes) {
        statusPill.setText(text);
        statusPill.setBackgroundResource(backgroundRes);
        statusPill.setTextColor(ContextCompat.getColor(this, textColorRes));
        statusPill.setCompoundDrawablesRelativeWithIntrinsicBounds(dotRes, 0, 0, 0);
    }

    private void setRunHint(String text) {
        runHint.setText(text);
    }

    private void addLog(String message) {
        if (message == null || message.trim().isEmpty()) return;
        String clean = message.replace('\n', ' ').replace('\r', ' ').trim();
        if (clean.length() > 170) clean = clean.substring(0, 167) + "…";
        logLines.addLast("› " + clean);
        while (logLines.size() > MAX_LOG_LINES) logLines.removeFirst();
        logText.setText(TextUtils.join("\n", logLines));
    }

    private void savePrefs() {
        prefs.edit()
                .putString(PREF_HOST, text(hostInput).trim().isEmpty() ? "127.0.0.1" : text(hostInput).trim())
                .putString(PREF_CONNECT_PORT, text(connectPortInput).trim())
                .putString(PREF_SELECTED, selectedPackage == null ? "" : selectedPackage)
                .putBoolean(PREF_PAIRED, pairedOnce)
                .apply();
    }

    private static String rootModeLabel(String mode) {
        if (mode == null) return "root";
        switch (mode) {
            case "direct":
                return "direct ADB root";
            case "su-c":
                return "su -c";
            case "su0":
                return "su 0";
            default:
                return mode;
        }
    }

    private void showFieldError(EditText field, String message) {
        field.setError(message);
        field.requestFocus();
        showErrorDialog(getString(R.string.error_connection_fields_title), message);
    }

    private void showErrorDialog(String title, String message) {
        new MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(R.string.action_ok, null)
                .show();
    }

    private void showErrorWithGuide(String title, String message) {
        new MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(R.string.action_ok, null)
                .setNeutralButton(R.string.action_open_guide, (d, w) ->
                        startActivity(new Intent(this, HelpActivity.class)))
                .show();
    }

    private void openDeveloperSettings() {
        if (connected || busyNow()) return;
        hideKeyboard();
        try {
            startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
        } catch (Exception first) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            } catch (Exception second) {
                addLog(getString(R.string.log_dev_settings_missing));
            }
        }
    }

    private void hideKeyboard() {
        try {
            View focus = getCurrentFocus();
            InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
            if (imm != null) {
                if (focus != null) {
                    imm.hideSoftInputFromWindow(focus.getWindowToken(), 0);
                } else if (hostInput.getWindowToken() != null) {
                    imm.hideSoftInputFromWindow(hostInput.getWindowToken(), 0);
                }
            }
            if (focus != null) focus.clearFocus();
        } catch (Exception ignored) {
        }
    }

    private static String text(EditText field) {
        return field.getText() == null ? "" : field.getText().toString();
    }

    private static int parsePort(String raw) {
        if (raw == null) return 0;
        String s = raw.trim();
        if (s.isEmpty()) return 0;
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
