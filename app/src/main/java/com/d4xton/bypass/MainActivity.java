package com.d4xton.bypass;

import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.media.AudioAttributes;
import android.media.MediaPlayer;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.util.Log;
import android.view.View;
import android.view.animation.AccelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.OvershootInterpolator;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ImageView;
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

public class MainActivity extends AppCompatActivity implements AppListAdapter.OnAppClickListener {
    private static final String TAG = "D4xtonBypass";
    private static final String PREFS = "d4xton_prefs";
    private static final String PREF_HOST = "host";
    private static final String PREF_PAIR_PORT = "pair_port";
    private static final String PREF_PAIR_CODE = "pair_code";
    private static final String PREF_PAIR_VERIFIED = "pair_verified";
    private static final String PREF_CONNECT_PORT = "connect_port";
    private static final String PREF_SELECTED = "selected_pkg";
    private static final String PREF_PAIRED = "paired";
    private static final int MAX_LOG_LINES = 5;
    private static final int TAB_CONNECT = 0;
    private static final int TAB_GAMES = 1;
    private static final int TAB_FRIDA = 2;

    private BypassEngine engine;
    private ProtectionStore protectionStore;
    private AppListAdapter adapter;
    private MdnsWatcher mdns;
    private SharedPreferences prefs;
    private MediaPlayer introSound;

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
    private TextView connectSuStatus;

    private TextView[] tabs;
    private View[] pages;
    private int activeTab = TAB_CONNECT;

    private View introOverlay;
    private ImageView introLogo;
    private TextView introTitle;
    private TextView introTagline;
    private TextView introStep;

    private View verifyOverlay;
    private PulseRingsView verifyRings;
    private ImageView verifyIcon;
    private TextView verifyTitle;
    private TextView verifyStatus;

    private TextView suStatusPill;
    private TextView suStatusText;
    private MaterialButton btnRecheckSu;

    private TextView fridaStatusText;
    private TextView fridaDetailText;
    private MaterialButton btnFridaInstall;
    private ProgressBar fridaProgress;
    private TextView versionFooter;

    private final List<AppEntry> apps = new ArrayList<>();
    private final ArrayDeque<String> logLines = new ArrayDeque<>();
    private final Handler main = new Handler(Looper.getMainLooper());

    private boolean connected;
    private boolean connecting;
    private boolean checkingGame;
    private boolean running;
    private boolean pairedOnce;
    private boolean pairVerified;
    private boolean suGranted;
    private boolean suCheckedOnce;
    private boolean suChecking;
    private boolean verifying;
    private boolean fridaChecking;
    private boolean fridaKnown;
    private boolean fridaInstalled;
    private boolean fridaInstalling;
    private String fridaError;
    private boolean introFinished;
    private boolean destroyed;

    private String rootMode;
    private String selectedPackage;
    private String lastSuccessPackage;
    private volatile int discoveredConnectPort;
    private String lastAutoPair = "";
    private String lastAutoConnect = "";
    private boolean settingText;
    private String initError;
    private String debugAutoRunPackage;
    private boolean debugAutoInstallFrida;
    private int debugTab = -1;
    private boolean debugAutoPair;

    private String savedPairPort = "";
    private String savedPairCode = "";
    private String savedConnectPort = "";
    private String savedHost = "127.0.0.1";
    private boolean triedSavedPair;
    private int lastTriedConnectPort;
    private boolean pendingUsedPair;
    private String pendingPairPort = "";
    private String pendingPairCode = "";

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
            Log.e(TAG, "Engine initialization failed", e);
        }

        bindViews();
        setupTabs();
        setupLogAndAdapter();

        savedHost = prefs.getString(PREF_HOST, "127.0.0.1");
        if (!AdbManager.isValidHost(savedHost)) savedHost = "127.0.0.1";
        savedConnectPort = prefs.getString(PREF_CONNECT_PORT, "");
        savedPairPort = prefs.getString(PREF_PAIR_PORT, "");
        savedPairCode = prefs.getString(PREF_PAIR_CODE, "");
        pairVerified = prefs.getBoolean(PREF_PAIR_VERIFIED, false);
        if (!isDigits(savedPairPort) || !isDigits(savedPairCode)) {
            savedPairPort = "";
            savedPairCode = "";
            pairVerified = false;
        }
        selectedPackage = prefs.getString(PREF_SELECTED, null);
        pairedOnce = prefs.getBoolean(PREF_PAIRED, false) || !savedConnectPort.isEmpty()
                || (!savedPairPort.isEmpty() && !savedPairCode.isEmpty());

        settingText = true;
        hostInput.setText(savedHost);
        pairPortInput.setText(savedPairPort);
        pairCodeInput.setText(savedPairCode);
        connectPortInput.setText(savedConnectPort);
        connectPortInput.setSelection(connectPortInput.getText().length());
        settingText = false;
        if (!savedConnectPort.isEmpty()) lastAutoConnect = savedConnectPort;
        if (!savedPairPort.isEmpty()) lastAutoPair = savedPairPort;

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
        btnRecheckSu.setOnClickListener(v -> onRecheckSuClicked());
        btnFridaInstall.setOnClickListener(v -> onFridaInstallClicked());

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

        versionFooter.setText(getString(R.string.version_footer, BuildConfig.VERSION_NAME,
                BuildConfig.FRIDA_VERSION));
        logText.setText(R.string.log_empty);
        loadApps();

        boolean skipIntro = false;
        if (BuildConfig.DEBUG) {
            Intent launch = getIntent();
            if (launch != null) {
                int testPairPort = launch.getIntExtra("d4xton_pair_port", 0);
                String testCode = launch.getStringExtra("d4xton_pair_code");
                int testConnectPort = launch.getIntExtra("d4xton_connect_port", 0);
                debugAutoPair = launch.getBooleanExtra("d4xton_auto_pair", false);
                skipIntro = launch.getBooleanExtra("d4xton_skip_intro", false);
                debugTab = launch.getIntExtra("d4xton_tab", -1);
                debugAutoInstallFrida = launch.getBooleanExtra("d4xton_install_frida", false);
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
            introFinished = true;
            introOverlay.setVisibility(View.GONE);
            setRunHint(getString(R.string.run_hint_disconnected));
            addLog("Initialization failed: " + (initError == null ? "unknown error" : initError));
            updateUi();
            return;
        }

        updateUi();
        boolean autoReconnect = !skipIntro && savedInstanceState == null && pairedOnce
                && AdbManager.isValidPort(parsePort(savedConnectPort));
        if (skipIntro) {
            introOverlay.setVisibility(View.GONE);
            introFinished = true;
            afterIntro(autoReconnect);
        } else {
            playIntroAnimation(autoReconnect);
        }
    }

    private void bindViews() {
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
        connectSuStatus = findViewById(R.id.connectSuStatus);

        tabs = new TextView[]{
                findViewById(R.id.tabConnect),
                findViewById(R.id.tabGames),
                findViewById(R.id.tabFrida)
        };
        pages = new View[]{
                findViewById(R.id.pageConnect),
                findViewById(R.id.pageGames),
                findViewById(R.id.pageFrida)
        };

        introOverlay = findViewById(R.id.introOverlay);
        introLogo = findViewById(R.id.introLogo);
        introTitle = findViewById(R.id.introTitle);
        introTagline = findViewById(R.id.introTagline);
        introStep = findViewById(R.id.introStep);

        verifyOverlay = findViewById(R.id.verifyOverlay);
        verifyRings = findViewById(R.id.verifyRings);
        verifyIcon = findViewById(R.id.verifyIcon);
        verifyTitle = findViewById(R.id.verifyTitle);
        verifyStatus = findViewById(R.id.verifyStatus);

        suStatusPill = findViewById(R.id.suStatusPill);
        suStatusText = findViewById(R.id.suStatusText);
        btnRecheckSu = findViewById(R.id.btnRecheckSu);

        fridaStatusText = findViewById(R.id.fridaStatusText);
        fridaDetailText = findViewById(R.id.fridaDetailText);
        btnFridaInstall = findViewById(R.id.btnFridaInstall);
        fridaProgress = findViewById(R.id.fridaProgress);
        versionFooter = findViewById(R.id.versionFooter);
    }

    private void setupTabs() {
        tabs[0].setOnClickListener(v -> selectTab(TAB_CONNECT, true));
        tabs[1].setOnClickListener(v -> selectTab(TAB_GAMES, true));
        tabs[2].setOnClickListener(v -> selectTab(TAB_FRIDA, true));
        updateTabVisuals(TAB_CONNECT, false);
        pages[0].setVisibility(View.VISIBLE);
        pages[1].setVisibility(View.GONE);
        pages[2].setVisibility(View.GONE);
    }

    private void setupLogAndAdapter() {
        adapter = new AppListAdapter(this, this);
        appList.setLayoutManager(new LinearLayoutManager(this));
        appList.setItemAnimator(null);
        appList.setHasFixedSize(false);
        appList.setAdapter(adapter);
    }

    // ---------------------------------------------------------------------
    // Intro animation and tabs
    // ---------------------------------------------------------------------

    private void startIntroSound() {
        stopIntroSound();
        try {
            AudioAttributes attrs = new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_GAME)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build();
            MediaPlayer player = MediaPlayer.create(this, R.raw.boot_sound, attrs, 0);
            if (player == null) return;
            player.setVolume(1f, 1f);
            player.setOnCompletionListener(mp -> {
                if (introSound == mp) introSound = null;
                try {
                    mp.release();
                } catch (Exception ignored) {
                }
            });
            introSound = player;
            player.start();
        } catch (Exception e) {
            Log.w(TAG, "Intro sound could not start", e);
        }
    }

    private void stopIntroSound() {
        MediaPlayer player = introSound;
        introSound = null;
        if (player == null) return;
        try {
            if (player.isPlaying()) player.stop();
        } catch (Exception ignored) {
        }
        try {
            player.release();
        } catch (Exception ignored) {
        }
    }

    private void playIntroAnimation(final boolean autoReconnectAfter) {
        startIntroSound();
        introFinished = false;
        introOverlay.setVisibility(View.VISIBLE);
        introOverlay.setAlpha(1f);
        introLogo.setAlpha(0f);
        introLogo.setScaleX(0.55f);
        introLogo.setScaleY(0.55f);
        introTitle.setAlpha(0f);
        introTitle.setTranslationY(22f);
        introTagline.setAlpha(0f);
        introTagline.setTranslationY(14f);
        introStep.setAlpha(0f);
        introStep.setTranslationY(10f);

        introLogo.animate().alpha(1f).scaleX(1f).scaleY(1f)
                .setStartDelay(160).setDuration(650)
                .setInterpolator(new OvershootInterpolator(1.8f)).start();
        introTitle.animate().alpha(1f).translationY(0f)
                .setStartDelay(400).setDuration(380)
                .setInterpolator(new DecelerateInterpolator()).start();
        introTagline.animate().alpha(1f).translationY(0f)
                .setStartDelay(560).setDuration(360)
                .setInterpolator(new DecelerateInterpolator()).start();
        introStep.animate().alpha(1f).translationY(0f)
                .setStartDelay(720).setDuration(340)
                .setInterpolator(new DecelerateInterpolator()).start();

        main.postDelayed(() -> {
            if (destroyed || isFinishing() || isDestroyed()) return;
            introOverlay.animate().alpha(0f).setDuration(320)
                    .withEndAction(() -> {
                        if (destroyed || isFinishing() || isDestroyed()) return;
                        introOverlay.setVisibility(View.GONE);
                        introFinished = true;
                        afterIntro(autoReconnectAfter);
                    }).start();
        }, 1750);
    }

    private void afterIntro(boolean autoReconnectAfter) {
        if (engine == null) return;
        if (debugTab >= 0 && debugTab <= TAB_FRIDA) {
            selectTab(debugTab, false);
        }
        if (debugAutoPair) {
            main.postDelayed(() -> {
                if (!destroyed && engine != null) onConnectClicked();
            }, 450);
        } else if (autoReconnectAfter) {
            if (!connected && !connecting && validSavedConnectPort()) {
                autoReconnect(savedHost, parsePort(savedConnectPort));
            }
        } else {
            setRunHint(getString(R.string.run_hint_disconnected));
            updateUi();
        }
        if (!connected && mdns != null) mdns.start();
    }

    private void selectTab(int index, boolean animate) {
        if (index < 0 || index > TAB_FRIDA) return;
        if (suChecking || verifying) return;
        if (index == activeTab) {
            if (!animate) updateTabVisuals(index, false);
            return;
        }
        hideKeyboard();
        final int oldIndex = activeTab;
        activeTab = index;
        updateTabVisuals(index, true);

        for (int i = 0; i < pages.length; i++) {
            if (i == index) continue;
            pages[i].animate().cancel();
            pages[i].setVisibility(View.GONE);
            pages[i].setAlpha(1f);
            pages[i].setTranslationX(0f);
        }
        final View oldPage = pages[oldIndex];
        final View newPage = pages[index];
        if (!animate) {
            oldPage.setVisibility(View.GONE);
            newPage.setVisibility(View.VISIBLE);
            newPage.setAlpha(1f);
            newPage.setTranslationX(0f);
        } else {
            float dx = getResources().getDisplayMetrics().density;
            oldPage.setVisibility(View.VISIBLE);
            oldPage.animate().cancel();
            oldPage.animate().alpha(0f)
                    .translationX(index > oldIndex ? -22f * dx : 22f * dx)
                    .setDuration(130).setInterpolator(new AccelerateInterpolator())
                    .withEndAction(() -> {
                        if (activeTab != oldIndex) return;
                        oldPage.setVisibility(View.GONE);
                        oldPage.setAlpha(1f);
                        oldPage.setTranslationX(0f);
                    }).start();
            newPage.animate().cancel();
            newPage.setVisibility(View.VISIBLE);
            newPage.setAlpha(0f);
            newPage.setTranslationX((index > oldIndex ? 28f : -28f) * dx);
            newPage.animate().alpha(1f).translationX(0f)
                    .setStartDelay(70).setDuration(220)
                    .setInterpolator(new DecelerateInterpolator()).start();
        }

        if (index == TAB_FRIDA && connected && suGranted && !suChecking && !verifying) {
            refreshFridaStatus();
        }
        if (index == TAB_GAMES && connected && suGranted) {
            AppEntry app = selectedEntry();
            if (app != null && !running && !checkingGame) {
                setRunHint(getString(R.string.run_hint_selected_format, app.label));
            }
        }
    }

    private void updateTabVisuals(int selected, boolean animate) {
        int primary = ContextCompat.getColor(this, R.color.text_primary);
        int secondary = ContextCompat.getColor(this, R.color.text_secondary);
        for (int i = 0; i < tabs.length; i++) {
            boolean sel = i == selected;
            tabs[i].setBackgroundResource(sel ? R.drawable.bg_tab_selected : R.drawable.bg_tab_idle);
            tabs[i].setTextColor(sel ? primary : secondary);
            tabs[i].setSelected(sel);
        }
        if (animate && selected >= 0 && selected < tabs.length) {
            View t = tabs[selected];
            t.animate().cancel();
            t.setScaleX(0.94f);
            t.setScaleY(0.94f);
            t.animate().scaleX(1f).scaleY(1f).setDuration(240)
                    .setInterpolator(new OvershootInterpolator(1.8f)).start();
        }
    }

    // ---------------------------------------------------------------------
    // SuperUser verification overlay
    // ---------------------------------------------------------------------

    private void showVerifyChecking() {
        verifyOverlay.animate().cancel();
        verifyOverlay.setVisibility(View.VISIBLE);
        verifyOverlay.setAlpha(0f);
        verifyOverlay.animate().alpha(1f).setDuration(180).start();
        verifyTitle.setText(R.string.verify_title);
        verifyStatus.setText(R.string.verify_checking);
        int cyan = ContextCompat.getColor(this, R.color.accent_cyan_soft);
        verifyIcon.setImageTintList(ColorStateList.valueOf(cyan));
        verifyIcon.setScaleX(0.85f);
        verifyIcon.setScaleY(0.85f);
        verifyIcon.animate().scaleX(1f).scaleY(1f).setDuration(500)
                .setInterpolator(new OvershootInterpolator(1.2f)).start();
        verifyRings.setRingColors(
                ContextCompat.getColor(this, R.color.accent_cyan),
                ContextCompat.getColor(this, R.color.accent_violet),
                ContextCompat.getColor(this, R.color.accent_cyan_soft));
    }

    private void showVerifyResult(boolean granted) {
        int color = ContextCompat.getColor(this,
                granted ? R.color.accent_green : R.color.accent_red);
        verifyTitle.setText(granted ? R.string.verify_success_title : R.string.verify_failed_title);
        verifyStatus.setText(granted ? R.string.verify_success_status : R.string.verify_failed_status);
        verifyIcon.setImageTintList(ColorStateList.valueOf(color));
        verifyIcon.animate().cancel();
        verifyIcon.setScaleX(0.75f);
        verifyIcon.setScaleY(0.75f);
        verifyIcon.animate().scaleX(1.08f).scaleY(1.08f).setDuration(260)
                .setInterpolator(new OvershootInterpolator(2.2f))
                .withEndAction(() -> verifyIcon.animate().scaleX(1f).scaleY(1f).setDuration(140).start())
                .start();
        verifyRings.setRingColors(color, ContextCompat.getColor(this, R.color.accent_cyan), color);
    }

    private void hideVerifyOverlay() {
        verifyOverlay.animate().cancel();
        verifyOverlay.animate().alpha(0f).setDuration(220)
                .withEndAction(() -> {
                    verifyOverlay.setVisibility(View.GONE);
                    verifyOverlay.setAlpha(1f);
                }).start();
    }

    // ---------------------------------------------------------------------
    // Connection flow
    // ---------------------------------------------------------------------

    private boolean validSavedConnectPort() {
        return !savedConnectPort.isEmpty() && AdbManager.isValidPort(parsePort(savedConnectPort));
    }

    private boolean canRetrySavedPair() {
        return pairVerified && !savedPairPort.isEmpty() && !savedPairCode.isEmpty()
                && AdbManager.isValidPort(parsePort(savedPairPort))
                && AdbManager.isValidCode(savedPairCode);
    }

    private boolean pairFieldsMatchSaved() {
        return !savedPairPort.isEmpty() && !savedPairCode.isEmpty()
                && text(pairPortInput).trim().equals(savedPairPort)
                && text(pairCodeInput).trim().equals(savedPairCode);
    }

    private boolean connectOnlyMode() {
        String pp = text(pairPortInput).trim();
        String pc = text(pairCodeInput).trim();
        if (pp.isEmpty() && pc.isEmpty()) return pairedOnce;
        return pairedOnce && pairVerified && pairFieldsMatchSaved();
    }

    private void autoReconnect(String host, int port) {
        if (engine == null) return;
        connecting = true;
        triedSavedPair = false;
        pendingUsedPair = false;
        lastTriedConnectPort = port;
        addLog(getString(R.string.log_checking_saved_port));
        setRunHint("Reconnecting with the saved connect port…");
        updateUi();
        engine.connectOnly(host, port, result -> {
            if (destroyed || isFinishing() || isDestroyed()) return;
            connecting = false;
            if (result.ok) {
                handleConnectionSuccess(result);
                return;
            }
            if ("pairing_required".equals(result.kind) && !triedSavedPair && canRetrySavedPair()) {
                triedSavedPair = true;
                addLog(getString(R.string.log_retry_saved_pair));
                retryWithSavedPair(port);
                return;
            }
            connected = false;
            rootMode = null;
            suGranted = false;
            suCheckedOnce = false;
            resetFridaState();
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

    private void retryWithSavedPair(int manualConnectPort) {
        if (engine == null || connecting || connected || !canRetrySavedPair()) return;
        String host = text(hostInput).trim();
        if (host.isEmpty()) host = "127.0.0.1";
        connecting = true;
        pendingUsedPair = true;
        pendingPairPort = savedPairPort;
        pendingPairCode = savedPairCode;
        lastTriedConnectPort = manualConnectPort;
        setRunHint("Pairing with the saved code…");
        addLog(getString(R.string.log_retry_saved_pair));
        updateUi();
        engine.pairAndConnect(host, parsePort(savedPairPort), savedPairCode, manualConnectPort,
                () -> discoveredConnectPort, this::onConnectionResult);
    }

    private void onConnectClicked() {
        if (engine == null || connecting || connected || running || checkingGame || verifying) return;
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

        boolean useSavedPair = pairPort > 0 && pairedOnce && pairVerified
                && pairPortStr.equals(savedPairPort) && code.equals(savedPairCode);
        boolean connectOnly = pairPort == 0 || useSavedPair;
        if (connectOnly && connectPort == 0) {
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
        if (!AdbManager.isValidHost(useHost)) return;

        connecting = true;
        triedSavedPair = false;
        lastTriedConnectPort = connectPort;
        lastSuccessPackage = null;
        pendingPairPort = pairPortStr;
        pendingPairCode = code;
        pendingUsedPair = !connectOnly;
        prefs.edit().putString(PREF_HOST, useHost).apply();

        if (connectOnly) {
            setRunHint("Connecting to headset…");
            addLog(getString(R.string.log_connecting_started));
            updateUi();
            engine.connectOnly(useHost, connectPort, this::onConnectionResult);
        } else {
            setRunHint("Pairing with headset…");
            addLog(getString(R.string.log_pairing_started));
            updateUi();
            engine.pairAndConnect(useHost, pairPort, code, connectPort,
                    () -> discoveredConnectPort, this::onConnectionResult);
        }
    }

    private void commitPendingPair() {
        if (pendingUsedPair && !pendingPairPort.isEmpty() && !pendingPairCode.isEmpty()) {
            savedPairPort = pendingPairPort;
            savedPairCode = pendingPairCode;
            pairVerified = true;
        }
        pendingUsedPair = false;
    }

    private void onConnectionResult(BypassEngine.ConnectionResult result) {
        if (destroyed || isFinishing() || isDestroyed()) return;
        connecting = false;
        if (result.ok) {
            handleConnectionSuccess(result);
            return;
        }
        if ("pairing_required".equals(result.kind) && !triedSavedPair && canRetrySavedPair()) {
            triedSavedPair = true;
            addLog(getString(R.string.log_retry_saved_pair));
            retryWithSavedPair(lastTriedConnectPort);
            return;
        }

        connected = false;
        rootMode = null;
        suGranted = false;
        suCheckedOnce = false;
        resetFridaState();
        if (result.paired) {
            pairedOnce = true;
            commitPendingPair();
            if (text(connectPortInput).trim().isEmpty() && discoveredConnectPort > 0) {
                settingText = true;
                lastAutoConnect = String.valueOf(discoveredConnectPort);
                connectPortInput.setText(lastAutoConnect);
                settingText = false;
            }
            savePrefs();
        } else if ("pairing_required".equals(result.kind)) {
            pairedOnce = false;
            pendingUsedPair = false;
            savePrefs();
        } else {
            pendingUsedPair = false;
        }

        addLog("Not connected: " + result.title);
        if ("paired_no_port".equals(result.kind)) {
            setRunHint("Paired. Enter the Connect port, then tap Connect.");
            Snackbar.make(findViewById(R.id.root), R.string.snack_paired_enter_port, Snackbar.LENGTH_LONG).show();
            if (connectPortInput.getText().length() == 0) connectPortInput.requestFocus();
        } else if ("pairing_required".equals(result.kind) || "pair_failed".equals(result.kind)) {
            addLog(getString(R.string.log_pairing_started));
            setRunHint("Pairing needed. Open Wireless debugging and enter a new pairing code.");
            showErrorWithGuide(result.title, result.body);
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
        commitPendingPair();
        String portText = String.valueOf(result.connectPort);
        settingText = true;
        if (!portText.equals(text(connectPortInput).trim())) {
            connectPortInput.setText(portText);
        }
        connectPortInput.setSelection(connectPortInput.getText().length());
        settingText = false;
        lastAutoConnect = portText;
        suGranted = false;
        suCheckedOnce = false;
        resetFridaState();
        savePrefs();
        if (mdns != null) mdns.stop();
        addLog(getString(R.string.log_connected_mode, rootModeLabel(result.rootMode)));
        setRunHint(getString(R.string.verify_title) + "…");
        Snackbar.make(findViewById(R.id.root), R.string.snack_connected, Snackbar.LENGTH_LONG).show();
        refreshProtectedStates();
        updateUi();
        performSuCheck(true, null);
    }

    private void onDisconnectClicked() {
        if (engine == null || connecting || running || checkingGame || verifying || !connected) return;
        connected = false;
        rootMode = null;
        suGranted = false;
        suCheckedOnce = false;
        resetFridaState();
        connecting = true;
        runHint.setText("Disconnecting…");
        updateUi();
        engine.disconnect(() -> {
            if (destroyed || isFinishing() || isDestroyed()) return;
            connecting = false;
            addLog(getString(R.string.log_disconnected));
            updateUi();
            if (mdns != null) mdns.start();
            Snackbar.make(findViewById(R.id.root), R.string.snack_disconnected, Snackbar.LENGTH_SHORT).show();
        });
    }

    // ---------------------------------------------------------------------
    // SuperUser and Frida panel
    // ---------------------------------------------------------------------

    private void onRecheckSuClicked() {
        if (engine == null || suChecking || verifying || connecting || running || checkingGame) return;
        performSuCheck(false, null);
    }

    private void performSuCheck(final boolean fromConnect, final Runnable onGranted) {
        if (engine == null) {
            showErrorDialog(getString(R.string.su_needed_title), getString(R.string.su_not_granted));
            return;
        }
        if (suChecking || verifying) return;
        suChecking = true;
        verifying = true;
        updateUi();
        showVerifyChecking();
        addLog(getString(R.string.log_su_checking));

        main.postDelayed(() -> {
            if (destroyed || isFinishing() || isDestroyed()) return;
            engine.checkSu(result -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                suChecking = false;
                suCheckedOnce = true;
                if (result.granted) {
                    suGranted = true;
                    updateSuUi();
                    addLog(getString(R.string.log_su_granted));
                    showVerifyResult(true);
                    updateUi();
                    main.postDelayed(() -> {
                        if (destroyed || isFinishing() || isDestroyed()) return;
                        hideVerifyOverlay();
                        verifying = false;
                        updateUi();
                        if (connected) refreshProtectedStates();
                        if (activeTab == TAB_FRIDA && connected) refreshFridaStatus();
                        if (fromConnect) handlePostConnectReady();
                        if (onGranted != null) onGranted.run();
                    }, 850);
                } else {
                    suGranted = false;
                    updateSuUi();
                    addLog(getString(R.string.log_su_denied));
                    showVerifyResult(false);
                    boolean wasConnected = connected;
                    connected = false;
                    rootMode = null;
                    resetFridaState();
                    if (wasConnected) engine.disconnect(null);
                    updateUi();
                    main.postDelayed(() -> {
                        if (destroyed || isFinishing() || isDestroyed()) return;
                        hideVerifyOverlay();
                        verifying = false;
                        setRunHint(getString(R.string.su_not_granted));
                        updateUi();
                        if (mdns != null) mdns.start();
                        showErrorDialog(getString(R.string.su_needed_title), getString(R.string.su_not_granted));
                    }, 1100);
                }
            });
        }, 380);
    }

    private void handlePostConnectReady() {
        AppEntry selected = selectedEntry();
        if (selected != null) {
            setRunHint(getString(R.string.run_hint_selected_format, selected.label));
        }
        if (!BuildConfig.DEBUG) return;
        if (debugTab >= 0 && debugTab <= TAB_FRIDA) selectTab(debugTab, true);
        if (debugAutoRunPackage != null) {
            final String pkg = debugAutoRunPackage;
            debugAutoRunPackage = null;
            selectedPackage = pkg;
            adapter.setSelectedPackage(pkg);
            updateUi();
            main.postDelayed(() -> {
                if (connected && suGranted && !running && !checkingGame && !connecting) onRunClicked();
            }, 900);
        }
        if (debugAutoInstallFrida) {
            debugAutoInstallFrida = false;
            main.postDelayed(() -> {
                if (connected && suGranted) {
                    selectTab(TAB_FRIDA, true);
                    onFridaInstallClicked();
                }
            }, 800);
        }
    }

    private void resetFridaState() {
        fridaChecking = false;
        fridaKnown = false;
        fridaInstalled = false;
        fridaInstalling = false;
        fridaError = null;
    }

    private void refreshFridaStatus() {
        if (engine == null || !connected || suChecking || verifying) {
            fridaChecking = false;
            updateFridaUi();
            return;
        }
        if (fridaChecking) return;
        fridaChecking = true;
        fridaKnown = false;
        fridaError = null;
        updateFridaUi();
        engine.checkFridaStatus((isConnected, installed, error) -> {
            if (destroyed || isFinishing() || isDestroyed()) return;
            fridaChecking = false;
            if (!connected || !isConnected) {
                updateFridaUi();
                return;
            }
            fridaKnown = true;
            fridaInstalled = installed;
            fridaError = error;
            updateFridaUi();
        });
    }

    private void onFridaInstallClicked() {
        if (engine == null || fridaInstalling) return;
        if (!connected) {
            Snackbar.make(findViewById(R.id.root), R.string.frida_need_connect, Snackbar.LENGTH_LONG).show();
            setRunHint(getString(R.string.frida_need_connect));
            selectTab(TAB_CONNECT, true);
            return;
        }
        if (suChecking || verifying || connecting || running || checkingGame) return;
        if (!suGranted) {
            updateUi();
            showErrorDialog(getString(R.string.su_needed_title), getString(R.string.su_not_granted));
            return;
        }
        if (fridaKnown && fridaInstalled) return;

        fridaInstalling = true;
        fridaKnown = false;
        fridaError = null;
        updateUi();
        BypassEngine.ProgressListener listener = new BypassEngine.ProgressListener() {
            @Override
            public void onStage(String text) {
            }

            @Override
            public void onLog(String text) {
                main.post(() -> addLog(text));
            }
        };
        engine.installFrida(listener, (ok, message) -> {
            if (destroyed || isFinishing() || isDestroyed()) return;
            fridaInstalling = false;
            if (ok) {
                fridaKnown = true;
                fridaInstalled = true;
                fridaError = null;
                addLog(getString(R.string.frida_install_ok));
                Snackbar.make(findViewById(R.id.root), R.string.frida_install_ok, Snackbar.LENGTH_LONG).show();
            } else {
                fridaKnown = false;
                fridaInstalled = false;
                fridaError = message;
                addLog("Frida install failed: " + (message == null ? "unknown error" : message));
                if (message != null && message.contains("SU not granted")) {
                    suGranted = false;
                    suCheckedOnce = true;
                    boolean wasConnected = connected;
                    connected = false;
                    rootMode = null;
                    resetFridaState();
                    if (wasConnected) engine.disconnect(null);
                    setRunHint(getString(R.string.su_not_granted));
                    showErrorDialog(getString(R.string.su_needed_title), getString(R.string.su_not_granted));
                    if (mdns != null) mdns.start();
                } else {
                    showErrorWithGuide(getString(R.string.frida_install_failed_title),
                            message == null ? "Unknown error." : message);
                }
            }
            updateUi();
        });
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
        if (running || checkingGame || connecting || verifying) return;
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
        if (app == null || running || checkingGame || connecting || verifying) return;
        if (app.packageName.equals(selectedPackage)) return;
        selectedPackage = app.packageName;
        lastSuccessPackage = null;
        adapter.setSelectedPackage(selectedPackage);
        prefs.edit().putString(PREF_SELECTED, selectedPackage).apply();
        addLog(getString(R.string.log_selected_format, app.label));
        if (connected && suGranted) {
            setRunHint(getString(R.string.run_hint_selected_format, app.label));
        }
        updateUi();
    }

    private void onRunClicked() {
        if (engine == null || connecting || checkingGame || running || verifying) return;
        if (!connected) {
            setRunHint(getString(R.string.run_hint_need_connect));
            selectTab(TAB_CONNECT, true);
            return;
        }
        if (!suGranted) {
            setRunHint(getString(R.string.run_hint_need_su));
            updateUi();
            showErrorDialog(getString(R.string.su_needed_title), getString(R.string.su_not_granted));
            return;
        }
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
            if (destroyed || isFinishing() || isDestroyed()) return;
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
        setRunHint("Checking SuperUser access…");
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
            if (destroyed || isFinishing() || isDestroyed()) return;
            running = false;
            if (result.ok) {
                protectionStore.put(app.packageName, app.label, result.pid, result.mode);
                updateAppProtectedState(app.packageName);
                lastSuccessPackage = app.packageName;
                setRunHint(getString(R.string.run_hint_active_format, app.label));
                addLog(getString(R.string.log_bypass_ok_format, app.label, result.pid));
                Snackbar.make(findViewById(R.id.root), getString(R.string.snack_bypass_ok_format, app.label),
                        Snackbar.LENGTH_LONG).show();
            } else if ("su_denied".equals(result.kind)) {
                suGranted = false;
                suCheckedOnce = true;
                addLog(getString(R.string.log_su_denied));
                setRunHint(getString(R.string.run_hint_need_su));
                updateUi();
                showErrorDialog(getString(R.string.su_needed_title), getString(R.string.su_not_granted));
            } else {
                if ("adb_gone".equals(result.kind) || "root_denied".equals(result.kind)) {
                    connected = false;
                    rootMode = null;
                    suGranted = false;
                    suCheckedOnce = false;
                    resetFridaState();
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
                if (destroyed || isFinishing() || isDestroyed()) return;
                if (pid <= 0 || pid != rec.pid) {
                    protectionStore.remove(rec.packageName, rec.pid);
                    updateAppProtectedState(rec.packageName);
                    if (rec.packageName.equals(lastSuccessPackage)) {
                        lastSuccessPackage = null;
                        if (connected && !running && suGranted) {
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
        boolean gating = suChecking || verifying;
        if (connected && gating) {
            setStatus(getString(R.string.status_connecting), R.drawable.bg_pill_neutral,
                    R.color.accent_amber, R.drawable.dot_amber);
        } else if (connected) {
            setStatus(getString(R.string.status_connected), R.drawable.bg_pill_online,
                    R.color.accent_green, R.drawable.dot_green);
        } else if (connecting) {
            setStatus(getString(R.string.status_connecting), R.drawable.bg_pill_neutral,
                    R.color.accent_amber, R.drawable.dot_amber);
        } else {
            setStatus(getString(R.string.status_not_connected), R.drawable.bg_pill_offline,
                    R.color.accent_red, R.drawable.dot_red);
        }

        boolean fieldsEnabled = !connected && !busy && !gating && engine != null;
        hostInput.setEnabled(fieldsEnabled);
        pairPortInput.setEnabled(fieldsEnabled);
        pairCodeInput.setEnabled(fieldsEnabled);
        connectPortInput.setEnabled(fieldsEnabled);
        btnSettings.setEnabled(fieldsEnabled);

        btnDisconnect.setVisibility(connected ? View.VISIBLE : View.GONE);
        btnDisconnect.setEnabled(connected && !busy && !gating && engine != null);

        int purple = ContextCompat.getColor(this, R.color.accent_violet);
        int white = ContextCompat.getColor(this, R.color.ink_on_violet);
        int disabledBg = ContextCompat.getColor(this, R.color.disabled_bg);
        int disabledText = ContextCompat.getColor(this, R.color.disabled_text);
        int connectingBg = ContextCompat.getColor(this, R.color.accent_violet_deep);
        int onlineBg = ContextCompat.getColor(this, R.color.pill_online_bg);
        int green = ContextCompat.getColor(this, R.color.accent_green);

        if (connected) {
            btnPairConnect.setEnabled(false);
            btnPairConnect.setText(R.string.btn_connected);
            btnPairConnect.setBackgroundTintList(ColorStateList.valueOf(onlineBg));
            btnPairConnect.setTextColor(ColorStateList.valueOf(green));
        } else if (connecting) {
            btnPairConnect.setEnabled(false);
            btnPairConnect.setText(R.string.btn_working);
            btnPairConnect.setBackgroundTintList(ColorStateList.valueOf(connectingBg));
            btnPairConnect.setTextColor(ColorStateList.valueOf(white));
        } else {
            boolean canConnect = engine != null && !running && !checkingGame && !gating;
            btnPairConnect.setEnabled(canConnect);
            btnPairConnect.setText(connectOnlyMode() ? R.string.btn_connect : R.string.btn_pair_connect);
            btnPairConnect.setBackgroundTintList(ColorStateList.valueOf(canConnect ? purple : disabledBg));
            btnPairConnect.setTextColor(ColorStateList.valueOf(canConnect ? white : disabledText));
        }

        connectedBanner.setVisibility(connected && !verifying ? View.VISIBLE : View.GONE);
        if (connected) {
            if (rootMode == null) {
                connectedBanner.setText(R.string.connected_banner);
            } else if (suGranted) {
                connectedBanner.setText(getString(R.string.connected_banner_su_format,
                        rootModeLabel(rootMode)));
            } else {
                connectedBanner.setText(getString(R.string.connected_banner_format,
                        rootModeLabel(rootMode)));
            }
        }

        if (running) {
            btnRun.setEnabled(false);
            btnRun.setText(R.string.btn_run_running);
            btnRun.setBackgroundTintList(ColorStateList.valueOf(connectingBg));
            btnRun.setTextColor(ColorStateList.valueOf(white));
        } else if (connected && suGranted && !connecting && !checkingGame && !gating) {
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
        btnRefreshApps.setEnabled(!running && !checkingGame && !connecting && !gating);
        btnRefreshApps.setAlpha(btnRefreshApps.isEnabled() ? 1f : 0.45f);

        if (engine == null) {
            btnPairConnect.setEnabled(false);
            btnRun.setEnabled(false);
        }
        updateAdapterEnabledState();
        updateSuUi();
        updateFridaUi();
    }

    private void updateAdapterEnabledState() {
        boolean locked = running || checkingGame || connecting || suChecking || verifying;
        float alpha = locked ? 0.55f : 1f;
        appList.setAlpha(alpha);
        appList.setClickable(!locked);
    }

    private void updateSuUi() {
        int pillBg;
        int dot;
        int color;
        String pillText;
        String statusText;
        if (suChecking) {
            pillBg = R.drawable.bg_pill_neutral;
            dot = R.drawable.dot_amber;
            color = R.color.accent_amber;
            pillText = getString(R.string.su_status_checking);
            statusText = getString(R.string.verify_checking);
        } else if (suGranted) {
            pillBg = R.drawable.bg_pill_online;
            dot = R.drawable.dot_green;
            color = R.color.accent_green;
            pillText = getString(R.string.su_status_granted);
            statusText = getString(R.string.su_status_text_granted);
        } else if (suCheckedOnce) {
            pillBg = R.drawable.bg_pill_offline;
            dot = R.drawable.dot_red;
            color = R.color.accent_red;
            pillText = getString(R.string.su_status_denied);
            statusText = getString(R.string.su_status_text_denied);
        } else {
            pillBg = R.drawable.bg_pill_neutral;
            dot = R.drawable.dot_slate;
            color = R.color.text_secondary;
            pillText = getString(R.string.su_status_unknown);
            statusText = getString(R.string.su_status_text_not_connected);
        }
        int textColor = ContextCompat.getColor(this, color);
        suStatusPill.setText(pillText);
        suStatusPill.setBackgroundResource(pillBg);
        suStatusPill.setTextColor(textColor);
        suStatusPill.setCompoundDrawablesRelativeWithIntrinsicBounds(dot, 0, 0, 0);
        suStatusText.setText(statusText);
        connectSuStatus.setText(pillText);
        connectSuStatus.setTextColor(textColor);
        btnRecheckSu.setEnabled(engine != null && !suChecking && !verifying && !connecting
                && !running && !checkingGame);
        btnRecheckSu.setAlpha(btnRecheckSu.isEnabled() ? 1f : 0.5f);
    }

    private void updateFridaUi() {
        int statusRes;
        int detailRes = R.string.frida_detail_not_connected;
        int buttonRes;
        boolean buttonEnabled = false;
        boolean showProgress = false;
        boolean installedStyle = false;
        boolean installingStyle = false;

        if (fridaInstalling) {
            statusRes = R.string.frida_status_checking;
            detailRes = R.string.frida_detail_installing;
            buttonRes = R.string.frida_installing_button;
            showProgress = true;
            installingStyle = true;
        } else if (!connected) {
            statusRes = R.string.frida_status_offline;
            detailRes = R.string.frida_detail_not_connected;
            buttonRes = R.string.frida_install_missing;
            buttonEnabled = engine != null && !connecting && !suChecking && !verifying && !running;
        } else if (!suGranted) {
            statusRes = R.string.frida_status_missing;
            detailRes = R.string.frida_detail_missing;
            buttonRes = R.string.frida_install_missing;
            buttonEnabled = false;
        } else if (!fridaKnown) {
            statusRes = R.string.frida_status_checking;
            detailRes = R.string.frida_detail_checking;
            buttonRes = R.string.frida_install_missing;
            showProgress = true;
        } else if (fridaInstalled) {
            statusRes = R.string.frida_status_installed;
            detailRes = R.string.frida_detail_installed;
            buttonRes = R.string.frida_installed_button;
            installedStyle = true;
        } else {
            statusRes = R.string.frida_status_missing;
            detailRes = R.string.frida_detail_missing;
            buttonRes = R.string.frida_install_missing;
            buttonEnabled = engine != null && connected && suGranted && !busyNow()
                    && !suChecking && !verifying;
        }

        fridaStatusText.setText(statusRes);
        if (fridaError != null && !fridaError.isEmpty() && connected && suGranted
                && fridaKnown && !fridaInstalled) {
            fridaDetailText.setText(getString(R.string.frida_detail_missing) + " (" + fridaError + ")");
        } else {
            fridaDetailText.setText(detailRes);
        }
        btnFridaInstall.setText(buttonRes);
        btnFridaInstall.setEnabled(buttonEnabled);
        int bg;
        int text;
        if (installedStyle) {
            bg = ContextCompat.getColor(this, R.color.pill_online_bg);
            text = ContextCompat.getColor(this, R.color.accent_green);
        } else if (installingStyle) {
            bg = ContextCompat.getColor(this, R.color.accent_violet_deep);
            text = ContextCompat.getColor(this, R.color.ink_on_violet);
        } else if (buttonEnabled) {
            bg = ContextCompat.getColor(this, R.color.accent_violet);
            text = ContextCompat.getColor(this, R.color.ink_on_violet);
        } else {
            bg = ContextCompat.getColor(this, R.color.disabled_bg);
            text = ContextCompat.getColor(this, R.color.disabled_text);
        }
        btnFridaInstall.setBackgroundTintList(ColorStateList.valueOf(bg));
        btnFridaInstall.setTextColor(ColorStateList.valueOf(text));
        fridaProgress.setVisibility(showProgress ? View.VISIBLE : View.GONE);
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
                .putString(PREF_PAIR_PORT, savedPairPort)
                .putString(PREF_PAIR_CODE, savedPairCode)
                .putBoolean(PREF_PAIR_VERIFIED, pairVerified)
                .putString(PREF_CONNECT_PORT, text(connectPortInput).trim())
                .putString(PREF_SELECTED, selectedPackage == null ? "" : selectedPackage)
                .putBoolean(PREF_PAIRED, pairedOnce)
                .apply();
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
                updateUi();
            } else {
                lastAutoConnect = value;
            }
        }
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
        if (destroyed || isFinishing() || isDestroyed()) return;
        new MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(R.string.action_ok, null)
                .show();
    }

    private void showErrorWithGuide(String title, String message) {
        if (destroyed || isFinishing() || isDestroyed()) return;
        new MaterialAlertDialogBuilder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton(R.string.action_ok, null)
                .setNeutralButton(R.string.action_open_guide, (d, w) ->
                        startActivity(new Intent(this, HelpActivity.class)))
                .show();
    }

    private void openDeveloperSettings() {
        if (connected || busyNow() || suChecking || verifying) return;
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

    @Override
    protected void onResume() {
        super.onResume();
        if (mdns != null && !connected && !running && (!introFinished || introOverlay.getVisibility() != View.VISIBLE)) {
            mdns.start();
        }
        if (connected && engine != null && !verifying && !suChecking && suGranted) refreshProtectedStates();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (mdns != null) mdns.stop();
        stopIntroSound();
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        stopIntroSound();
        if (mdns != null) mdns.stop();
        if (engine != null && isFinishing()) engine.shutdown();
        super.onDestroy();
    }

    private static boolean isDigits(String s) {
        if (s == null || s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) return false;
        }
        return true;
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
