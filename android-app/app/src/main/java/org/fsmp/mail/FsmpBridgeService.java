package org.fsmp.mail;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class FsmpBridgeService extends Service {
    public static final String ACTION_START_OR_RESTART = "org.fsmp.mail.START_OR_RESTART";
    public static final String ACTION_ENSURE_RUNNING = "org.fsmp.mail.ENSURE_RUNNING";
    public static final String ACTION_STOP = "org.fsmp.mail.STOP";
    public static final String PREFS_NAME = "fsmp_bridge";
    public static final String DEFAULT_BOOTSTRAP_RELAYS =
            "https://fsmp.costadelgrillo.com,https://fsmp.narrasite.com";

    private static final String LOG_TAG = "FSMPBridge";
    private static final String KEYSTORE_ALIAS = "FSMP_PREFS_AES_KEY_V1";
    private static final String ENC_PREFIX = "enc:v1:";
    private static final String CHANNEL_ID = "fsmp_bridge_channel";
    private static final int NOTIF_ID = 101;
    private static final String ALERT_CHANNEL_ID = "fsmp_alert_channel";
    private static final int ALERT_NOTIF_ID = 102;
    private static final LinkedList<String> LOG_RING = new LinkedList<>();

    private static volatile Process daemonProcess = null;
    private static volatile boolean shouldRun = false;
    private static volatile long daemonGeneration = 0L;
    private static volatile String activeConfigSignature = "";

    public static void ensureRunningSafely(Context ctx, String reason) {
        try {
            Intent svc = new Intent(ctx, FsmpBridgeService.class);
            svc.setAction(ACTION_ENSURE_RUNNING);
            if (Build.VERSION.SDK_INT >= 26) {
                ctx.startForegroundService(svc);
            } else {
                ctx.startService(svc);
            }
        } catch (Throwable t) {
            appendLog("[warn] Background start (" + reason + ") deferred: " + t.getMessage());
        }
    }

    public static boolean isDaemonAlive() {
        Process p = daemonProcess;
        if (p == null) return false;
        try {
            p.exitValue();
            return false;
        } catch (IllegalThreadStateException alive) {
            return true;
        }
    }

    public static List<String> getLogsSnapshot() {
        synchronized (LOG_RING) {
            return new ArrayList<>(LOG_RING);
        }
    }

    static void appendLog(String line) {
        Log.i(LOG_TAG, line);
        synchronized (LOG_RING) {
            if (LOG_RING.size() >= 100) {
                LOG_RING.removeFirst();
            }
            LOG_RING.addLast(line);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null && intent.getAction() != null
                ? intent.getAction()
                : ACTION_ENSURE_RUNNING;

        if (ACTION_STOP.equals(action)) {
            shouldRun = false;
            FsmpKeepaliveJobService.cancel(this);
            stopDaemon();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        boolean configured = prefs.getBoolean("configured", false);
        String address = prefs.getString("address", "");
        String seedHex = getSecretPref(prefs, "seedHex", "");
        String relayUrl = prefs.getString("relayUrl", DEFAULT_BOOTSTRAP_RELAYS);
        if (!configured && "http://127.0.0.1:8787".equals(relayUrl)) {
            relayUrl = DEFAULT_BOOTSTRAP_RELAYS;
        }
        String lanIp = prefs.getString("lanIp", "");
        String orgCert = prefs.getString("orgCert", "");
        boolean hasLegacySeedOnly = prefs.contains("seedHex") && !prefs.contains("localPass");
        String localPass = getSecretPref(prefs, "localPass", "");
        String adminToken = ensureAdminToken(prefs);
        ensureDataDirName(prefs, address, seedHex);
        int coverSecs = prefs.getInt("coverSecs", 300);

        if (configured && localPass.isEmpty()) {
            localPass = hasLegacySeedOnly ? "fsmp" : generateRandomHex(16);
            putSecretPref(prefs, "localPass", localPass);
        }

        shouldRun = true;
        if (configured) {
            FsmpKeepaliveJobService.schedule(this);
        }

        Notification notif = buildNotification(address);
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID, notif);
        }

        String cfgSig = configured + "|" + address + "|" + seedHex + "|" + relayUrl + "|" + lanIp + "|" + orgCert + "|" + localPass + "|" + adminToken + "|" + coverSecs;
        if (ACTION_ENSURE_RUNNING.equals(action) && isDaemonAlive() && cfgSig.equals(activeConfigSignature)) {
            return START_STICKY;
        }

        restartDaemon(address, seedHex, relayUrl, lanIp, orgCert, localPass, adminToken, coverSecs, cfgSig);
        return START_STICKY;
    }

    private static SecretKey getOrCreatePrefsKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEYSTORE_ALIAS)) {
            return (SecretKey) ks.getKey(KEYSTORE_ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new KeyGenParameterSpec.Builder(
                KEYSTORE_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return kg.generateKey();
    }

    public static synchronized void putSecretPref(SharedPreferences prefs, String key, String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) {
            prefs.edit().remove(key).apply();
            return;
        }
        try {
            SecretKey sk = getOrCreatePrefsKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, sk);
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            String encoded = ENC_PREFIX
                    + Base64.encodeToString(iv, Base64.NO_WRAP)
                    + ":"
                    + Base64.encodeToString(ct, Base64.NO_WRAP);
            prefs.edit().putString(key, encoded).apply();
        } catch (Exception e) {
            appendLog("[error] Keystore encryption failed for " + key + ": " + e.getMessage());
            throw new IllegalStateException("AndroidKeyStore unavailable for secret storage", e);
        }
    }

    public static synchronized String getSecretPref(SharedPreferences prefs, String key, String defaultVal) {
        String raw = prefs.getString(key, null);
        if (raw == null || raw.isEmpty()) {
            return defaultVal;
        }
        if (raw.startsWith(ENC_PREFIX)) {
            try {
                String rest = raw.substring(ENC_PREFIX.length());
                int colon = rest.indexOf(':');
                if (colon <= 0) return defaultVal;
                byte[] iv = Base64.decode(rest.substring(0, colon), Base64.DEFAULT);
                byte[] ct = Base64.decode(rest.substring(colon + 1), Base64.DEFAULT);
                SecretKey sk = getOrCreatePrefsKey();
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, sk, new GCMParameterSpec(128, iv));
                return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
            } catch (Exception e) {
                appendLog("[error] Keystore decryption failed for " + key + ": " + e.getMessage());
                return defaultVal;
            }
        }
        // Transparent migration of legacy plaintext entry into AndroidKeyStore AES-GCM
        try {
            putSecretPref(prefs, key, raw);
        } catch (Exception ignored) {
        }
        return raw;
    }

    public static String generateRandomHex(int numBytes) {
        byte[] rnd = new byte[numBytes];
        new SecureRandom().nextBytes(rnd);
        StringBuilder sb = new StringBuilder(numBytes * 2);
        for (byte b : rnd) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static String ensureAdminToken(SharedPreferences prefs) {
        String existing = getSecretPref(prefs, "adminToken", "");
        if (existing != null && existing.trim().length() >= 32) {
            return existing.trim();
        }
        String tok = generateRandomHex(32);
        putSecretPref(prefs, "adminToken", tok);
        return tok;
    }

    public static synchronized String ensureDataDirName(SharedPreferences prefs, String address, String seedHex) {
        String existing = prefs.getString("dataDirName", "");
        if (existing != null && !existing.trim().isEmpty()) {
            return existing.trim();
        }
        String computed = (address == null || address.trim().isEmpty() || seedHex == null || seedHex.trim().isEmpty())
                ? "fsmpd_multi"
                : "fsmpd_" + shortHash(address + ":" + seedHex);
        prefs.edit().putString("dataDirName", computed).apply();
        return computed;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        super.onTaskRemoved(rootIntent);
        if (shouldRun) {
            scheduleImmediateRevival();
        }
    }

    @Override
    public void onDestroy() {
        boolean revive = shouldRun;
        stopDaemon();
        if (revive) {
            scheduleImmediateRevival();
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void scheduleImmediateRevival() {
        try {
            AlarmManager am = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            Intent restartIntent = new Intent(getApplicationContext(), FsmpBridgeService.class);
            restartIntent.setAction(ACTION_ENSURE_RUNNING);
            int piFlags = PendingIntent.FLAG_ONE_SHOT
                    | PendingIntent.FLAG_UPDATE_CURRENT
                    | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
            PendingIntent pi = (Build.VERSION.SDK_INT >= 26)
                    ? PendingIntent.getForegroundService(getApplicationContext(), 7702, restartIntent, piFlags)
                    : PendingIntent.getService(getApplicationContext(), 7702, restartIntent, piFlags);
            am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + 1500L, pi);
        } catch (Throwable t) {
            appendLog("[warn] Revival alarm skipped: " + t.getMessage());
        }
    }

    private synchronized void stopDaemon() {
        daemonGeneration++;
        Process p = daemonProcess;
        daemonProcess = null;
        if (p != null) {
            p.destroy();
            try {
                if (Build.VERSION.SDK_INT >= 26) {
                    if (!p.waitFor(2, TimeUnit.SECONDS)) {
                        p.destroyForcibly();
                    }
                } else {
                    p.destroy();
                }
            } catch (InterruptedException ignored) {
                if (Build.VERSION.SDK_INT >= 26) {
                    p.destroyForcibly();
                }
            }
            appendLog("[bridge] Stopped native fsmpd daemon");
        }
    }

    private synchronized void restartDaemon(
            String address,
            String seedHex,
            String relayUrl,
            String lanIp,
            String orgCert,
            String localPass,
            String adminToken,
            int coverSecs,
            String cfgSig
    ) {
        stopDaemon();
        final long myGen = ++daemonGeneration;
        activeConfigSignature = cfgSig;

        try {
            File binFile = new File(getApplicationInfo().nativeLibraryDir, "libfsmpd.so");
            if (!binFile.exists()) {
                appendLog("[error] Missing native binary: " + binFile.getAbsolutePath());
                return;
            }

            SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
            String dirName = ensureDataDirName(prefs, address, seedHex);
            File dataDir = new File(getFilesDir(), dirName);
            if (!dataDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dataDir.mkdirs();
            }
            File accountsFile = new File(dataDir, "accounts.json");
            boolean hasPersistedAccounts = accountsFile.exists() && accountsFile.length() > 10L;

            String[] relayParts = relayUrl.split(",");
            String primaryRelay = relayParts.length > 0 ? relayParts[0].trim() : "https://fsmp.costadelgrillo.com";
            if (primaryRelay.isEmpty()) primaryRelay = "https://fsmp.costadelgrillo.com";

            ProcessBuilder pb = new ProcessBuilder(binFile.getAbsolutePath());
            pb.redirectErrorStream(true);
            Map<String, String> env = pb.environment();
            env.put("FSMP_ALLOW_EMPTY_BOOTSTRAP", "1");
            if (hasPersistedAccounts || address == null || address.isEmpty() || seedHex == null || seedHex.isEmpty()) {
                // accounts.json is the single source of truth once initialized; empty startup enters onboarding UI cleanly
                env.remove("FSMP_ADDRESS");
                env.remove("FSMP_SELF_SYNC_SEED_HEX");
                env.remove("FSMP_ORG_CERT");
                env.remove("FSMP_LOCAL_PASSWORD");
            } else {
                env.put("FSMP_ADDRESS", address);
                env.put("FSMP_SELF_SYNC_SEED_HEX", seedHex);
            }
            env.put("FSMP_RELAY_URL", primaryRelay);
            env.put("FSMP_RELAYS", relayUrl);
            env.put("FSMP_POW_BITS", "14");
            env.put("FSMP_STAMP_BITS", "12");
            env.put("FSMP_ORG_POLICY", "model-a");
            env.put("FSMP_DATA_DIR", dataDir.getAbsolutePath());
            env.put("FSMP_HTTP_ADDR", "127.0.0.1:7780");
            env.put("FSMP_IMAP_ADDR", "127.0.0.1:1143");
            env.put("FSMP_SMTP_ADDR", "127.0.0.1:1025");
            env.put("FSMP_COVER_SECS", String.valueOf(Math.max(0, Math.min(3600, coverSecs))));

            String resolveSpec = buildResolveSpec(relayUrl, lanIp);
            if (!resolveSpec.isEmpty()) {
                env.put("FSMP_RELAY_RESOLVE", resolveSpec);
            } else {
                env.remove("FSMP_RELAY_RESOLVE");
            }
            if (!hasPersistedAccounts && address != null && !address.isEmpty() && seedHex != null && !seedHex.isEmpty()) {
                if (orgCert != null && !orgCert.trim().isEmpty()) {
                    env.put("FSMP_ORG_CERT", orgCert.trim());
                } else {
                    env.remove("FSMP_ORG_CERT");
                }
                if (localPass != null && !localPass.trim().isEmpty()) {
                    env.put("FSMP_LOCAL_PASSWORD", localPass.trim());
                } else {
                    env.remove("FSMP_LOCAL_PASSWORD");
                }
            }
            if (adminToken != null && !adminToken.trim().isEmpty()) {
                env.put("FSMP_ADMIN_TOKEN", adminToken.trim());
            } else {
                env.remove("FSMP_ADMIN_TOKEN");
            }

            appendLog("[bridge] Starting native ARM64 fsmpd -> " + relayUrl);
            final Process p = pb.start();
            daemonProcess = p;

            Thread logThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        appendLog(line);
                        int alertIdx = line.indexOf("FSMP_ALERT:");
                        if (alertIdx >= 0) {
                            postAlertNotification(
                                    line.substring(alertIdx + "FSMP_ALERT:".length()).trim());
                        }
                    }
                } catch (Exception e) {
                    appendLog("[bridge] Log reader ended: " + e.getMessage());
                }
            }, "fsmpd-logs");
            logThread.setDaemon(true);
            logThread.start();

            Thread watchdogThread = new Thread(() -> {
                try {
                    int exitCode = p.waitFor();
                    if (shouldRun && myGen == daemonGeneration) {
                        appendLog("[watchdog] Native fsmpd exited unexpectedly (code " + exitCode + "); respawning in 2s...");
                        Thread.sleep(2000L);
                        if (shouldRun && myGen == daemonGeneration) {
                            restartDaemon(address, seedHex, relayUrl, lanIp, orgCert, localPass, adminToken, coverSecs, cfgSig);
                        }
                    }
                } catch (InterruptedException ignored) {
                }
            }, "fsmpd-watchdog");
            watchdogThread.setDaemon(true);
            watchdogThread.start();
        } catch (Exception e) {
            appendLog("[error] Failed starting fsmpd: " + e.getMessage());
        }
    }

    private static String buildResolveSpec(String relayUrlsCsv, String lanIp) {
        if (lanIp == null || lanIp.trim().isEmpty() || relayUrlsCsv == null) return "";
        String cleanIp = lanIp.trim();
        StringBuilder sb = new StringBuilder();
        for (String item : relayUrlsCsv.split(",")) {
            String raw = item.trim();
            if (raw.isEmpty()) continue;
            try {
                URL u = new URL(raw);
                String host = u.getHost();
                if ("http".equalsIgnoreCase(u.getProtocol())
                        && (host.endsWith(".lan") || host.endsWith(".local"))) {
                    int port = u.getPort() != -1 ? u.getPort() : 80;
                    if (sb.length() > 0) sb.append(',');
                    sb.append(host).append(':').append(cleanIp).append(':').append(port);
                }
            } catch (Exception ignored) {
            }
        }
        return sb.toString();
    }

    private static String shortHash(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 6; i++) {
                sb.append(String.format("%02x", d[i]));
            }
            return sb.toString();
        } catch (Exception e) {
            return "default";
        }
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm == null) return;

            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "FSMP Sovereign Bridge",
                    NotificationManager.IMPORTANCE_LOW
            );
            ch.setDescription("Runs local encrypted IMAP/SMTP bridge for Thunderbird");
            nm.createNotificationChannel(ch);

            NotificationChannel alertCh = new NotificationChannel(
                    ALERT_CHANNEL_ID,
                    "FSMP Delivery Alerts",
                    NotificationManager.IMPORTANCE_HIGH
            );
            alertCh.setDescription("Alerts when an outgoing email exceeds protocol limits");
            nm.createNotificationChannel(alertCh);
        }
    }

    private void postAlertNotification(String alertText) {
        try {
            Intent openIntent = new Intent(this, MainActivity.class);
            int piFlags = PendingIntent.FLAG_UPDATE_CURRENT
                    | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
            PendingIntent pi = PendingIntent.getActivity(this, 1, openIntent, piFlags);

            Notification.Builder b = (Build.VERSION.SDK_INT >= 26)
                    ? new Notification.Builder(this, ALERT_CHANNEL_ID)
                    : new Notification.Builder(this);

            Notification notif = b.setContentTitle("FSMP Send Rejected (25 MB Limit)")
                    .setContentText(alertText)
                    .setStyle(new Notification.BigTextStyle().bigText(alertText))
                    .setSmallIcon(R.drawable.ic_launcher)
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .build();

            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.notify(ALERT_NOTIF_ID, notif);
            }
        } catch (Throwable t) {
            appendLog("[warn] Failed posting alert notification: " + t.getMessage());
        }
    }

    private Notification buildNotification(String address) {
        Intent openIntent = new Intent(this, MainActivity.class);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Notification.Builder b = (Build.VERSION.SDK_INT >= 26)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        String title = (address == null || address.isEmpty())
                ? "FSMP Mail Ready"
                : "FSMP Mail Active (" + address + ")";
        return b.setContentTitle(title)
                .setContentText("Built-in Client + IMAP 127.0.0.1:1143 • SMTP 127.0.0.1:1025")
                .setSmallIcon(R.drawable.ic_launcher)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }
}
