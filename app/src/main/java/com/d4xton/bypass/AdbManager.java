package com.d4xton.bypass;

import android.content.Context;
import android.os.Build;
import android.util.Log;

import androidx.annotation.NonNull;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.muntashirakon.adb.AbsAdbConnectionManager;
import io.github.muntashirakon.adb.AdbStream;

/**
 * On-device ADB client for Wireless Debugging.
 *
 * Only safe, fixed operations are exposed to the rest of the app. Every shell command is built
 * here from constants, validated integers or package names that came from PackageManager.
 * Nothing in this class mounts, remounts, or writes to a system partition.
 */
final class AdbManager extends AbsAdbConnectionManager {
    private static final String TAG = "D4xtonAdb";
    static final String WORK_DIR = "/data/local/tmp/d4xton";
    static final String REMOTE_FRIDA = WORK_DIR + "/frida-server";
    static final String REMOTE_FRIDA_TMP = WORK_DIR + "/frida-server.new";
    static final String REMOTE_FRIDA_PID = WORK_DIR + "/frida.pid";
    static final String REMOTE_FRIDA_LOG = WORK_DIR + "/frida.log";
    static final String REMOTE_ZYMFIX = WORK_DIR + "/fixzymbiote";
    static final String REMOTE_ZYMFIX_TMP = WORK_DIR + "/fixzymbiote.new";

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern HOSTNAME = Pattern.compile("^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$");
    private static final Pattern PACKAGE = Pattern.compile("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$");
    private static final Pattern SHA256_LINE = Pattern.compile("(?m)^([0-9a-fA-F]{64})\\s");
    private static final Pattern MARKER = Pattern.compile("__D4X_RC:(\\d+)");

    private static AdbManager instance;

    static synchronized AdbManager get(Context context) throws Exception {
        if (instance == null) {
            instance = new AdbManager(context.getApplicationContext());
        }
        return instance;
    }

    static final class ShellResult {
        final String output;
        final boolean timedOut;

        ShellResult(String output, boolean timedOut) {
            this.output = output == null ? "" : output;
            this.timedOut = timedOut;
        }
    }

    static final class RootResult {
        final boolean ok;
        final int code;
        final String output;
        final boolean timedOut;

        RootResult(boolean ok, int code, String output, boolean timedOut) {
            this.ok = ok;
            this.code = code;
            this.output = output == null ? "" : output;
            this.timedOut = timedOut;
        }
    }

    static final class RootProbe {
        final boolean ok;
        final String mode;
        final String detail;

        RootProbe(boolean ok, String mode, String detail) {
            this.ok = ok;
            this.mode = mode;
            this.detail = detail;
        }
    }

    private final Context appContext;
    private PrivateKey privateKey;
    private X509Certificate certificate;
    private String rootMode; // "direct", "su-c", "su0" or null

    private AdbManager(Context context) throws Exception {
        appContext = context;
        setApi(Build.VERSION.SDK_INT);
        setTimeout(12, TimeUnit.SECONDS);
        setThrowOnUnauthorised(true);
        loadOrCreateKeys();
    }

    // ---------------------------------------------------------------------
    // ADB key + certificate (stored in this app's private files directory)
    // ---------------------------------------------------------------------

    private void loadOrCreateKeys() throws Exception {
        File keyFile = new File(appContext.getFilesDir(), "adb_private_key.pk8");
        File certFile = new File(appContext.getFilesDir(), "adb_certificate.der");
        if (keyFile.isFile() && certFile.isFile()) {
            try {
                byte[] keyBytes = Files.readAllBytes(keyFile.toPath());
                byte[] certBytes = Files.readAllBytes(certFile.toPath());
                privateKey = KeyFactory.getInstance("RSA")
                        .generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
                certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new java.io.ByteArrayInputStream(certBytes));
                if (privateKey != null && certificate != null) return;
            } catch (Exception e) {
                Log.w(TAG, "Stored ADB key could not be read; creating a new one", e);
            }
        }

        // Use Android's default JCA providers for RSA and X.509 signatures. Android ships a
        // built-in provider named "BC" that conflicts with BouncyCastle's provider name, so the
        // certificate builder below must not request BouncyCastle's provider explicitly.
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom());
        KeyPair pair = generator.generateKeyPair();

        X500Name subject = new X500Name("CN=D4xton's Bypass");
        BigInteger serial = new BigInteger(63, new SecureRandom()).add(BigInteger.ONE);
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 24L * 60L * 60L * 1000L);
        Date notAfter = new Date(now + 3650L * 24L * 60L * 60L * 1000L);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject, serial, notBefore, notAfter, subject, pair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .build(pair.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter()
                .getCertificate(builder.build(signer));

        privateKey = pair.getPrivate();
        certificate = cert;

        writePrivate(keyFile, privateKey.getEncoded());
        writePrivate(certFile, certificate.getEncoded());
    }

    private static void writePrivate(File file, byte[] data) throws IOException {
        File tmp = new File(file.getParentFile(), file.getName() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
            out.getFD().sync();
        }
        if (file.exists() && !file.delete()) {
            throw new IOException("Could not replace " + file.getName());
        }
        if (!tmp.renameTo(file)) {
            throw new IOException("Could not store " + file.getName());
        }
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(false, false);
        //noinspection ResultOfMethodCallIgnored
        file.setReadable(true, true);
        //noinspection ResultOfMethodCallIgnored
        file.setWritable(false, false);
        //noinspection ResultOfMethodCallIgnored
        file.setWritable(true, true);
    }

    @NonNull
    @Override
    protected PrivateKey getPrivateKey() {
        return privateKey;
    }

    @NonNull
    @Override
    protected Certificate getCertificate() {
        return certificate;
    }

    @NonNull
    @Override
    protected String getDeviceName() {
        return "D4xton's Bypass";
    }

    // ---------------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------------

    static boolean isValidHost(String host) {
        if (host == null) return false;
        String h = host.trim();
        if (h.isEmpty() || h.length() > 253) return false;
        if (IPV4.matcher(h).matches()) {
            String[] parts = h.split("\\.");
            for (String p : parts) {
                try {
                    int v = Integer.parseInt(p);
                    if (v < 0 || v > 255) return false;
                } catch (NumberFormatException e) {
                    return false;
                }
            }
            return true;
        }
        return HOSTNAME.matcher(h).matches();
    }

    static boolean isValidPort(int port) {
        return port >= 1 && port <= 65535;
    }

    static boolean isValidCode(String code) {
        return code != null && code.matches("^\\d{6}$");
    }

    static boolean isValidPackage(String pkg) {
        return pkg != null && pkg.length() <= 255 && PACKAGE.matcher(pkg).matches();
    }

    // ---------------------------------------------------------------------
    // Pairing / connection
    // ---------------------------------------------------------------------

    void pairDevice(String host, int pairPort, String code) throws Exception {
        if (!isValidHost(host) || !isValidPort(pairPort) || !isValidCode(code)) {
            throw new IllegalArgumentException("Invalid pairing details.");
        }
        boolean ok = pair(host.trim(), pairPort, code);
        if (!ok) throw new IOException("Pairing was rejected.");
    }

    void connectSession(String host, int connectPort) throws Exception {
        if (!isValidHost(host) || !isValidPort(connectPort)) {
            throw new IllegalArgumentException("Invalid connection details.");
        }
        try {
            disconnect();
        } catch (Exception ignored) {
        }
        rootMode = null;
        boolean ok = connect(host.trim(), connectPort);
        if (!ok) throw new IOException("Connection timed out. Check the connect port.");
    }

    void disconnectSession() {
        rootMode = null;
        try {
            disconnect();
        } catch (Exception e) {
            Log.d(TAG, "disconnect: " + e.getMessage());
        }
    }

    boolean isSessionConnected() {
        return isConnected();
    }

    String getRootMode() {
        return rootMode;
    }

    // ---------------------------------------------------------------------
    // Shell helpers
    // ---------------------------------------------------------------------

    /**
     * Runs a command through the ADB shell service as the normal shell user and waits for the
     * stream to close. A reader thread makes the wait interruptible and time-bounded.
     */
    ShellResult runShell(String command, long timeoutMs) throws Exception {
        AdbStream stream = openStream("shell:" + command);
        final InputStream in;
        try {
            in = stream.openInputStream();
        } catch (RuntimeException e) {
            try {
                stream.close();
            } catch (Exception ignored) {
            }
            throw e;
        }

        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final CountDownLatch done = new CountDownLatch(1);
        Thread reader = new Thread(() -> {
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = in.read(buf)) > 0) {
                    synchronized (out) {
                        if (out.size() < 262144) out.write(buf, 0, Math.min(n, 262144 - out.size()));
                    }
                }
            } catch (Exception ignored) {
            } finally {
                done.countDown();
            }
        }, "d4xton-adb-read");
        reader.setDaemon(true);
        reader.start();

        boolean finished = done.await(timeoutMs, TimeUnit.MILLISECONDS);
        if (!finished) {
            try {
                stream.close();
            } catch (Exception ignored) {
            }
            done.await(800, TimeUnit.MILLISECONDS);
        }
        String text;
        synchronized (out) {
            text = out.toString(StandardCharsets.UTF_8.name());
        }
        return new ShellResult(text, !finished);
    }

    private static String shellSingleQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static boolean hasZeroId(String output) {
        if (output == null) return false;
        for (String line : output.split("\\r?\\n")) {
            String t = line.trim();
            if (t.equals("0")) return true;
            if (t.equals("uid=0") || t.startsWith("uid=0(")) return true;
        }
        return false;
    }

    /**
     * Checks whether an ADB shell is already root, or whether su works from the shell user.
     * A root manager may show a prompt on the headset while this runs.
     */
    RootProbe detectRoot(long timeoutMs) {
        rootMode = null;
        try {
            ShellResult direct = runShell("id -u", 5000);
            if (!direct.timedOut && hasZeroId(direct.output)) {
                rootMode = "direct";
                return new RootProbe(true, rootMode, direct.output.trim());
            }
        } catch (Exception e) {
            Log.d(TAG, "direct root check failed: " + e.getMessage());
        }

        String detail = "";
        // Try "su 0" first with a short timeout: some root managers answer it immediately
        // while the first su call in a shell session can sit until the timeout.
        long firstTimeout = Math.min(timeoutMs, 5000);
        try {
            ShellResult su0 = runShell("su 0 sh -c 'id -u' 2>&1", firstTimeout);
            if (!su0.timedOut && hasZeroId(su0.output)) {
                rootMode = "su0";
                return new RootProbe(true, rootMode, su0.output.trim());
            }
            detail = su0.output.trim();
            if (su0.timedOut) detail = "Root request timed out. Approve it on the headset.";
        } catch (Exception e) {
            detail = e.getMessage() == null ? "su failed" : e.getMessage();
        }

        long secondTimeout = Math.max(timeoutMs - firstTimeout, 5000);
        try {
            ShellResult suC = runShell("su -c 'id -u' 2>&1", secondTimeout);
            if (!suC.timedOut && hasZeroId(suC.output)) {
                rootMode = "su-c";
                return new RootProbe(true, rootMode, suC.output.trim());
            }
            if (detail.isEmpty() && !suC.output.trim().isEmpty()) detail = suC.output.trim();
        } catch (Exception e) {
            if (detail.isEmpty()) detail = e.getMessage() == null ? "su failed" : e.getMessage();
        }

        rootMode = null;
        return new RootProbe(false, null, detail);
    }

    /**
     * Runs one of the app's fixed root helpers. Uses the root mode found by detectRoot().
     * The marker reports the real exit code even when su prints prompts or warnings.
     */
    RootResult runRoot(String command, long timeoutMs) throws Exception {
        if (rootMode == null) {
            return new RootResult(false, -1, "Root access has not been confirmed.", false);
        }
        String script = command + "; echo __D4X_RC:$?";
        String shell;
        switch (rootMode) {
            case "direct":
                shell = script;
                break;
            case "su-c":
                shell = "su -c " + shellSingleQuote(script) + " 2>&1";
                break;
            case "su0":
                shell = "su 0 sh -c " + shellSingleQuote(script) + " 2>&1";
                break;
            default:
                return new RootResult(false, -1, "Unknown root mode.", false);
        }
        ShellResult res = runShell(shell, timeoutMs);
        Matcher m = MARKER.matcher(res.output);
        int code = -1;
        String markerText = null;
        while (m.find()) {
            markerText = m.group(0);
            code = Integer.parseInt(m.group(1));
        }
        if (res.timedOut) {
            return new RootResult(false, -1, res.output, true);
        }
        boolean ok = markerText != null && code == 0;
        return new RootResult(ok, code, res.output, false);
    }

    boolean ensureWorkDir() throws Exception {
        String command = "mkdir -p " + WORK_DIR + " && chmod 700 " + WORK_DIR + " && echo D4X_DIR_OK";
        ShellResult r = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            r = runShell(command, 6000);
            if (!r.timedOut && r.output.contains("D4X_DIR_OK")) return true;
            Thread.sleep(250);
        }
        String detail = r == null ? "no result" : (r.timedOut ? "timed out" : r.output.trim());
        if (detail.length() > 160) detail = detail.substring(0, 160);
        throw new IOException("Could not create " + WORK_DIR + (detail.isEmpty() ? "" : " (" + detail + ")"));
    }

    String remoteSha256(String remotePath) throws Exception {
        if (!remotePath.startsWith(WORK_DIR + "/")) {
            throw new IllegalArgumentException("Unsafe remote path");
        }
        ShellResult r = runShell("sha256sum " + remotePath + " 2>/dev/null", 15000);
        if (r.timedOut) return "";
        Matcher m = SHA256_LINE.matcher(r.output);
        return m.find() ? m.group(1).toLowerCase(Locale.ROOT) : "";
    }

    void forceStop(String pkg) throws Exception {
        if (!isValidPackage(pkg)) throw new IllegalArgumentException("Invalid package name");
        runShell("am force-stop " + pkg, 6000);
    }

    int pidOf(String pkg) {
        if (!isValidPackage(pkg)) return 0;
        int pid = pidOfExact(pkg);
        if (pid == 0) pid = pidOfExact(pkg + ":xr");
        return pid;
    }

    private int pidOfExact(String name) {
        try {
            ShellResult r = runShell("pidof " + name + " 2>/dev/null", 3000);
            if (r.timedOut) return 0;
            for (String token : r.output.trim().split("\\s+")) {
                try {
                    int pid = Integer.parseInt(token);
                    if (pid > 0) return pid;
                } catch (NumberFormatException ignored) {
                }
            }
        } catch (Exception e) {
            Log.d(TAG, "pidOf failed: " + e.getMessage());
        }
        return 0;
    }

    String tailFridalog() {
        try {
            ShellResult r = runShell("tail -n 12 " + REMOTE_FRIDA_LOG + " 2>/dev/null", 3000);
            String t = r.output.trim();
            if (t.length() > 500) t = t.substring(t.length() - 500);
            return t;
        } catch (Exception e) {
            return "";
        }
    }
}
