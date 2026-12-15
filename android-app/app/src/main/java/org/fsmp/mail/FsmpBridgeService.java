package org.fsmp.mail;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class FsmpBridgeService extends Service {
    public static final String ACTION_START_OR_RESTART = "org.fsmp.mail.START_OR_RESTART";
    public static final String ACTION_STOP = "org.fsmp.mail.STOP";
    public static final String PREFS_NAME = "fsmp_bridge";
    private static final String CHANNEL_ID = "fsmp_bridge_channel";
    private static final int NOTIF_ID = 101;
    private static final LinkedList<String> LOG_RING = new LinkedList<>();

    private static volatile Process daemonProcess = null;
    private Thread logThread = null;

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

    private static void appendLog(String line) {
        synchronized (LOG_RING) {
            if (LOG_RING.size() >= 60) {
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
        String action = intent != null ? intent.getAction() : ACTION_START_OR_RESTART;
        if (ACTION_STOP.equals(action)) {
            stopDaemon();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        SharedPreferences prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        boolean configured = prefs.getBoolean("configured", false);
        String address = prefs.getString("address", "");
        String seedHex = prefs.getString("seedHex", "");
        String relayUrl = prefs.getString("relayUrl", "http://fsmp.lan");
        String lanIp = prefs.getString("lanIp", "192.168.11.59");

        if (!configured || address.isEmpty() || seedHex.isEmpty()) {
            stopSelf();
            return START_NOT_STICKY;
        }

        Notification notif = buildNotification(address);
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID, notif);
        }

        restartDaemon(address, seedHex, relayUrl, lanIp);
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        stopDaemon();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private synchronized void stopDaemon() {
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
                p.destroyForcibly();
            }
            appendLog("[bridge] Stopped native fsmpd daemon");
        }
    }

    private synchronized void restartDaemon(String address, String seedHex, String relayUrl, String lanIp) {
        stopDaemon();
        try {
            File binFile = new File(getApplicationInfo().nativeLibraryDir, "libfsmpd.so");
            if (!binFile.exists()) {
                appendLog("[error] Missing native binary: " + binFile.getAbsolutePath());
                return;
            }

            String stateKey = shortHash(address + ":" + seedHex);
            File dataDir = new File(getFilesDir(), "fsmpd_" + stateKey);
            if (!dataDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dataDir.mkdirs();
            }

            ProcessBuilder pb = new ProcessBuilder(binFile.getAbsolutePath());
            pb.redirectErrorStream(true);
            Map<String, String> env = pb.environment();
            env.put("FSMP_ADDRESS", address);
            env.put("FSMP_SELF_SYNC_SEED_HEX", seedHex);
            env.put("FSMP_RELAY_URL", relayUrl);
            env.put("FSMP_POW_BITS", "14");
            env.put("FSMP_STAMP_BITS", "12");
            env.put("FSMP_ORG_POLICY", "model-a");
            env.put("FSMP_DATA_DIR", dataDir.getAbsolutePath());
            env.put("FSMP_HTTP_ADDR", "127.0.0.1:7780");
            env.put("FSMP_IMAP_ADDR", "127.0.0.1:1143");
            env.put("FSMP_SMTP_ADDR", "127.0.0.1:1025");
            env.put("FSMP_COVER_SECS", "45");

            String resolveSpec = buildResolveSpec(relayUrl, lanIp);
            if (!resolveSpec.isEmpty()) {
                env.put("FSMP_RELAY_RESOLVE", resolveSpec);
            } else {
                env.remove("FSMP_RELAY_RESOLVE");
            }

            appendLog("[bridge] Starting native ARM64 fsmpd for " + address + " -> " + relayUrl);
            Process p = pb.start();
            daemonProcess = p;

            logThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        appendLog(line);
                    }
                } catch (Exception e) {
                    appendLog("[bridge] Log reader ended: " + e.getMessage());
                }
            }, "fsmpd-logs");
            logThread.setDaemon(true);
            logThread.start();
        } catch (Exception e) {
            appendLog("[error] Failed starting fsmpd: " + e.getMessage());
        }
    }

    private static String buildResolveSpec(String relayUrl, String lanIp) {
        if (lanIp == null || lanIp.trim().isEmpty()) return "";
        try {
            URL u = new URL(relayUrl);
            String host = u.getHost();
            if ("http".equalsIgnoreCase(u.getProtocol())
                    && (host.endsWith(".lan") || host.endsWith(".local"))) {
                int port = u.getPort() != -1 ? u.getPort() : 80;
                return host + ":" + lanIp.trim() + ":" + port;
            }
        } catch (Exception ignored) {
        }
        return "";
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
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID,
                    "FSMP Sovereign Bridge",
                    NotificationManager.IMPORTANCE_LOW
            );
            ch.setDescription("Runs local encrypted IMAP/SMTP bridge for Thunderbird");
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.createNotificationChannel(ch);
        }
    }

    private Notification buildNotification(String address) {
        Intent openIntent = new Intent(this, MainActivity.class);
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Notification.Builder b = (Build.VERSION.SDK_INT >= 26)
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        return b.setContentTitle("FSMP Bridge Active (" + address + ")")
                .setContentText("IMAP 127.0.0.1:1143 • SMTP 127.0.0.1:1025")
                .setSmallIcon(R.drawable.ic_launcher)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }
}
