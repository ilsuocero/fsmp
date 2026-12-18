package org.fsmp.mail;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.PowerManager;
import android.provider.MediaStore;
import android.provider.Settings;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.UUID;

public class MainActivity extends Activity {
    private static final int REQ_PICK_CERT = 2001;
    private static final int REQ_CREATE_DOC = 2002;
    private static final int REQ_CAMERA_PERM = 2003;
    private static final int REQ_FILE_CHOOSER = 2004;
    private WebView webView;
    private String pendingPickPurpose = "";
    private ValueCallback<Uri[]> filePathCallback;
    private PermissionRequest pendingPermissionRequest;
    private String pendingCloudContent = "";
    private String pendingCloudFileName = "";

    private static String jsonError(String msg) {
        return "{\"error\":" + JSONObject.quote(msg != null ? msg : "Unknown error") + "}";
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Hardware screen-capture & AI scraper isolation
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );

        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1001);
            }
        }

        // Always start native fsmpd daemon on open so onboarding, QR pairing, and vault restore work immediately
        SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
        if (prefs.getBoolean("configured", false)) {
            FsmpKeepaliveJobService.schedule(this);
        }
        FsmpBridgeService.ensureRunningSafely(this, "activity_open");

        webView = new WebView(this);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(false);
        ws.setAllowFileAccessFromFileURLs(false);
        ws.setAllowUniversalAccessFromFileURLs(false);
        ws.setMediaPlaybackRequiresUserGesture(false);
        webView.setWebViewClient(new WebViewClient() {
            private boolean isAllowedNavigation(Uri u) {
                if (u == null) return false;
                String scheme = u.getScheme();
                if ("file".equals(scheme)) {
                    String path = u.getPath();
                    return path != null && path.startsWith("/android_asset/") && !path.contains("..");
                }
                if ("http".equals(scheme)) {
                    String host = u.getHost();
                    int port = u.getPort();
                    return ("127.0.0.1".equals(host) || "localhost".equals(host)) && port == 7780;
                }
                return false;
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !isAllowedNavigation(request != null ? request.getUrl() : null);
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return !isAllowedNavigation(url != null ? Uri.parse(url) : null);
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(
                    WebView view,
                    ValueCallback<Uri[]> callback,
                    FileChooserParams fileChooserParams
            ) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                    filePathCallback = null;
                }
                filePathCallback = callback;
                try {
                    Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("*/*");
                    if (fileChooserParams != null && fileChooserParams.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) {
                        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    }
                    startActivityForResult(Intent.createChooser(intent, "Select File"), REQ_FILE_CHOOSER);
                    return true;
                } catch (Exception e) {
                    if (filePathCallback != null) {
                        filePathCallback.onReceiveValue(null);
                        filePathCallback = null;
                    }
                    return false;
                }
            }

            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> {
                    Uri origin = request.getOrigin();
                    boolean trustedOrigin = origin != null && (
                            "file".equals(origin.getScheme())
                                    || ("http".equals(origin.getScheme())
                                    && origin.getPort() == 7780
                                    && ("127.0.0.1".equals(origin.getHost()) || "localhost".equals(origin.getHost())))
                    );
                    if (!trustedOrigin) {
                        request.deny();
                        return;
                    }
                    String[] resources = request.getResources();
                    boolean wantsVideo = false;
                    if (resources != null) {
                        for (String r : resources) {
                            if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) {
                                wantsVideo = true;
                                break;
                            }
                        }
                    }
                    if (!wantsVideo) {
                        request.deny();
                        return;
                    }
                    if (Build.VERSION.SDK_INT >= 23
                            && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                        if (pendingPermissionRequest != null) {
                            pendingPermissionRequest.deny();
                        }
                        pendingPermissionRequest = request;
                        requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA_PERM);
                        return;
                    }
                    request.grant(new String[]{PermissionRequest.RESOURCE_VIDEO_CAPTURE});
                });
            }
        });
        webView.addJavascriptInterface(new FsmpBridgeCtl(), "FsmpBridgeCtl");

        setContentView(webView);
        webView.loadUrl("file:///android_asset/www/index.html");
    }

    private void forceStartOrRestartBridgeService() {
        Intent svc = new Intent(this, FsmpBridgeService.class);
        svc.setAction(FsmpBridgeService.ACTION_START_OR_RESTART);
        if (Build.VERSION.SDK_INT >= 26) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }
    }

    private boolean isBatteryOptimizationIgnored() {
        if (Build.VERSION.SDK_INT >= 23) {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                return pm.isIgnoringBatteryOptimizations(getPackageName());
            }
        }
        return true;
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA_PERM && pendingPermissionRequest != null) {
            PermissionRequest req = pendingPermissionRequest;
            pendingPermissionRequest = null;
            boolean granted = grantResults != null && grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            if (granted) {
                req.grant(req.getResources());
            } else {
                req.deny();
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER) {
            if (filePathCallback != null) {
                Uri[] results = null;
                if (resultCode == RESULT_OK && data != null) {
                    if (data.getClipData() != null && data.getClipData().getItemCount() > 0) {
                        int count = data.getClipData().getItemCount();
                        results = new Uri[count];
                        for (int i = 0; i < count; i++) {
                            results[i] = data.getClipData().getItemAt(i).getUri();
                        }
                    } else if (data.getData() != null) {
                        results = new Uri[]{data.getData()};
                    }
                }
                filePathCallback.onReceiveValue(results);
                filePathCallback = null;
            }
            return;
        }
        if (requestCode == REQ_CREATE_DOC) {
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                final Uri uri = data.getData();
                final String content = pendingCloudContent;
                final String fn = pendingCloudFileName;
                new Thread(() -> {
                    boolean ok = false;
                    String msg;
                    try (OutputStream os = getContentResolver().openOutputStream(uri)) {
                        if (os == null) throw new Exception("Unable to open destination URI");
                        os.write(content.getBytes(StandardCharsets.UTF_8));
                        ok = true;
                        msg = "Saved " + fn + " to selected Cloud / Folder";
                    } catch (Exception e) {
                        msg = "Cloud save failed: " + e.getMessage();
                    }
                    final boolean finalOk = ok;
                    final String finalMsg = msg;
                    if (webView != null) {
                        webView.post(() -> webView.evaluateJavascript(
                                "if(window.onNativeCloudSaved)window.onNativeCloudSaved(" + finalOk + "," + JSONObject.quote(finalMsg) + ");",
                                null
                        ));
                    }
                }).start();
            } else if (webView != null) {
                webView.post(() -> webView.evaluateJavascript(
                        "if(window.onNativeCloudSaved)window.onNativeCloudSaved(false,\"Save cancelled\");",
                        null
                ));
            }
            return;
        }
        if (requestCode == REQ_PICK_CERT && resultCode == RESULT_OK && data != null && data.getData() != null) {
            final Uri uri = data.getData();
            final String purpose = pendingPickPurpose;
            new Thread(() -> {
                try (InputStream is = getContentResolver().openInputStream(uri)) {
                    if (is == null) return;
                    ByteArrayOutputStream baos = new ByteArrayOutputStream();
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = is.read(buf)) != -1 && baos.size() < 1048576) {
                        baos.write(buf, 0, n);
                    }
                    final String text = new String(baos.toByteArray(), StandardCharsets.UTF_8);
                    if (webView != null) {
                        webView.post(() -> webView.evaluateJavascript(
                                "window.onNativeFilePicked(" + JSONObject.quote(purpose) + ", " + JSONObject.quote(text) + ");",
                                null
                        ));
                    }
                } catch (Exception ignored) {
                }
            }).start();
        }
    }

    private static boolean isXiaomiFamily() {
        String m = (Build.MANUFACTURER != null ? Build.MANUFACTURER : "").toLowerCase(Locale.ROOT);
        String b = (Build.BRAND != null ? Build.BRAND : "").toLowerCase(Locale.ROOT);
        return m.contains("xiaomi") || b.contains("xiaomi") || b.contains("redmi") || b.contains("poco");
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    public final class FsmpBridgeCtl {
        @JavascriptInterface
        public String generateRandomSeedHex() {
            byte[] b = new byte[32];
            new SecureRandom().nextBytes(b);
            StringBuilder sb = new StringBuilder(64);
            for (byte x : b) sb.append(String.format("%02x", x));
            return sb.toString();
        }

        @JavascriptInterface
        public String getStateJson() {
            try {
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                JSONObject out = new JSONObject();
                out.put("configured", prefs.getBoolean("configured", false));
                out.put("address", prefs.getString("address", ""));
                out.put("relayUrl", prefs.getString("relayUrl", "https://fsmp.narrasite.com,https://fsmp.costadelgrillo.com"));
                out.put("lanIp", prefs.getString("lanIp", ""));
                out.put("orgCert", prefs.getString("orgCert", ""));
                boolean wasConfigured = prefs.getBoolean("configured", false);
                String localPass = FsmpBridgeService.getSecretPref(prefs, "localPass", "");
                if (localPass.isEmpty() && wasConfigured && prefs.contains("seedHex")) {
                    localPass = "fsmp";
                }
                out.put("localPass", localPass);
                out.put("processAlive", FsmpBridgeService.isDaemonAlive());
                out.put("batteryUnrestricted", isBatteryOptimizationIgnored());
                out.put("isXiaomi", isXiaomiFamily());
                out.put("manufacturer", Build.MANUFACTURER != null ? Build.MANUFACTURER : "");
                out.put("coverSecs", prefs.getInt("coverSecs", 300));
                try {
                    PackageInfo pInfo = getPackageManager().getPackageInfo(getPackageName(), 0);
                    out.put("appVersionName", pInfo.versionName != null ? pInfo.versionName : "0.8.1");
                    long vCode = Build.VERSION.SDK_INT >= 28 ? pInfo.getLongVersionCode() : pInfo.versionCode;
                    out.put("appVersionCode", vCode);
                } catch (Exception ignored) {
                    out.put("appVersionName", "0.8.1");
                    out.put("appVersionCode", 19);
                }
                out.put("logs", new JSONArray(FsmpBridgeService.getLogsSnapshot()));

                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                JSONObject daemonStatus = httpGetJson("http://127.0.0.1:7780/api/status", adminToken);
                if (daemonStatus != null) {
                    out.put("daemon", daemonStatus);
                }
                JSONArray accountsList = httpGetJsonArray("http://127.0.0.1:7780/api/accounts", adminToken);
                if (accountsList != null) {
                    out.put("accounts", accountsList);
                }
                return out.toString();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public String saveAndStart(String address, String seedHex, String relayUrl, String lanIp, String orgCert) {
            try {
                String cleanAddr = address.trim().toLowerCase(Locale.ROOT);
                if (!cleanAddr.startsWith("p:") && !cleanAddr.startsWith("o:")) {
                    return "{\"error\":\"Address must start with p: or o:\"}";
                }
                String cleanSeed = seedHex.trim().toLowerCase(Locale.ROOT);
                if (!cleanSeed.matches("^[0-9a-f]{64}$")) {
                    return "{\"error\":\"Master Seed must be 64 hex characters\"}";
                }
                StringBuilder relayCsv = new StringBuilder();
                if (relayUrl != null) {
                    for (String part : relayUrl.split(",")) {
                        String cleanPart = part.trim().replaceAll("/+$", "");
                        if (!cleanPart.isEmpty()) {
                            if (relayCsv.length() > 0) relayCsv.append(',');
                            relayCsv.append(cleanPart);
                        }
                    }
                }
                String cleanRelay = relayCsv.length() > 0 ? relayCsv.toString() : "https://fsmp.narrasite.com,https://fsmp.costadelgrillo.com";

                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                boolean wasConfigured = prefs.getBoolean("configured", false);
                String localPass = FsmpBridgeService.getSecretPref(prefs, "localPass", "");
                if (localPass.isEmpty()) {
                    if (wasConfigured && prefs.contains("seedHex")) {
                        localPass = "fsmp";
                    } else {
                        localPass = FsmpBridgeService.generateRandomHex(16);
                    }
                }

                prefs.edit()
                        .putBoolean("configured", true)
                        .putString("address", cleanAddr)
                        .putString("relayUrl", cleanRelay)
                        .putString("lanIp", lanIp == null ? "" : lanIp.trim())
                        .putString("orgCert", orgCert == null ? "" : orgCert.trim().toLowerCase(Locale.ROOT))
                        .apply();
                FsmpBridgeService.putSecretPref(prefs, "seedHex", cleanSeed);
                FsmpBridgeService.putSecretPref(prefs, "localPass", localPass);

                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                FsmpKeepaliveJobService.schedule(MainActivity.this);
                forceStartOrRestartBridgeService();
                for (int i = 0; i < 15; i++) {
                    Thread.sleep(200);
                    if (httpGetJson("http://127.0.0.1:7780/api/status", adminToken) != null) break;
                }
                return getStateJson();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public String stopBridge() {
            Intent svc = new Intent(MainActivity.this, FsmpBridgeService.class);
            svc.setAction(FsmpBridgeService.ACTION_STOP);
            startService(svc);
            return "{\"ok\":true}";
        }

        @JavascriptInterface
        public String startBridge() {
            SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
            String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
            FsmpKeepaliveJobService.schedule(MainActivity.this);
            forceStartOrRestartBridgeService();
            try {
                for (int i = 0; i < 15; i++) {
                    Thread.sleep(200);
                    if (httpGetJson("http://127.0.0.1:7780/api/status", adminToken) != null) break;
                }
            } catch (InterruptedException ignored) {
            }
            return getStateJson();
        }

        @JavascriptInterface
        public String copyToClipboard(String label, String text) {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null) return "{\"error\":\"Clipboard unavailable\"}";
                cm.setPrimaryClip(ClipData.newPlainText(label != null ? label : "FSMP", text != null ? text : ""));
                return "{\"ok\":true}";
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public String updateRelaySettings(String relayUrl, String lanIp, int coverSecs) {
            try {
                StringBuilder relayCsv = new StringBuilder();
                if (relayUrl != null) {
                    for (String part : relayUrl.split(",")) {
                        String cleanPart = part.trim().replaceAll("/+$", "");
                        if (!cleanPart.isEmpty()) {
                            if (relayCsv.length() > 0) relayCsv.append(',');
                            relayCsv.append(cleanPart);
                        }
                    }
                }
                String cleanRelay = relayCsv.length() > 0 ? relayCsv.toString() : "https://fsmp.narrasite.com,https://fsmp.costadelgrillo.com";
                int clampedCover = Math.max(0, Math.min(3600, coverSecs));
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                prefs.edit()
                        .putString("relayUrl", cleanRelay)
                        .putString("lanIp", lanIp == null ? "" : lanIp.trim())
                        .putInt("coverSecs", clampedCover)
                        .apply();
                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                FsmpKeepaliveJobService.schedule(MainActivity.this);
                forceStartOrRestartBridgeService();
                for (int i = 0; i < 15; i++) {
                    Thread.sleep(200);
                    if (httpGetJson("http://127.0.0.1:7780/api/status", adminToken) != null) break;
                }
                return getStateJson();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public String daemonRequest(String method, String path, String bodyJson) {
            HttpURLConnection conn = null;
            try {
                if (path == null || !path.startsWith("/api/")) {
                    return "{\"error\":\"Invalid daemon API path\"}";
                }
                for (int i = 0; i < path.length(); i++) {
                    char ch = path.charAt(i);
                    if (ch < 0x20 || ch == 0x7f || Character.isWhitespace(ch)) {
                        return "{\"error\":\"Invalid control/whitespace character in path\"}";
                    }
                }
                URL u = new URL("http://127.0.0.1:7780" + path);
                if (!"http".equals(u.getProtocol())
                        || !"127.0.0.1".equals(u.getHost())
                        || u.getPort() != 7780
                        || u.getUserInfo() != null
                        || !u.getPath().startsWith("/api/")) {
                    return "{\"error\":\"Blocked non-loopback daemon target\"}";
                }
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                conn = (HttpURLConnection) u.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setRequestMethod(method);
                conn.setConnectTimeout(3000);
                conn.setReadTimeout(10000);
                if (adminToken != null && !adminToken.isEmpty()) {
                    conn.setRequestProperty("Authorization", "Bearer " + adminToken);
                }
                boolean hasBodyMethod = "POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method);
                if (bodyJson != null && !bodyJson.isEmpty() && hasBodyMethod) {
                    byte[] payload = bodyJson.getBytes(StandardCharsets.UTF_8);
                    conn.setRequestProperty("Content-Type", "application/json");
                    conn.setDoOutput(true);
                    conn.setFixedLengthStreamingMode(payload.length);
                    try (OutputStream os = conn.getOutputStream()) {
                        os.write(payload);
                    }
                }
                int code = conn.getResponseCode();
                InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                if (is != null) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
                    is.close();
                }
                JSONObject res = new JSONObject();
                res.put("status", code);
                res.put("body", new String(baos.toByteArray(), StandardCharsets.UTF_8));
                return res.toString();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            } finally {
                if (conn != null) conn.disconnect();
            }
        }

        @JavascriptInterface
        public String exportThunderbirdK9s() {
            try {
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                JSONArray accounts = httpGetJsonArray("http://127.0.0.1:7780/api/accounts", adminToken);

                StringBuilder accountsXml = new StringBuilder();
                String primaryBridgeEmail = toBridgeEmail(prefs.getString("address", "p:user"));
                String singleAddress = prefs.getString("address", "p:user");
                int exportedCount = 0;

                if (accounts != null && accounts.length() > 0) {
                    for (int i = 0; i < accounts.length(); i++) {
                        JSONObject acc = accounts.getJSONObject(i);
                        String accAddr = acc.optString("address", "");
                        String accBridge = acc.optString("bridgeEmail", toBridgeEmail(accAddr));
                        String accPass = acc.optString("localPassword", FsmpBridgeService.getSecretPref(prefs, "localPass", "fsmp"));
                        if (accAddr.isEmpty()) continue;
                        if (i == 0 || acc.optBoolean("isPrimary", false)) {
                            primaryBridgeEmail = accBridge;
                            singleAddress = accAddr;
                        }
                        accountsXml.append(buildK9sAccountXml(accAddr, accBridge, accPass));
                        exportedCount++;
                    }
                }

                if (exportedCount == 0) {
                    String address = prefs.getString("address", "p:user");
                    String bridgeEmail = toBridgeEmail(address);
                    JSONObject st = httpGetJson("http://127.0.0.1:7780/api/status", adminToken);
                    if (st != null && st.has("bridgeEmail")) {
                        bridgeEmail = st.getString("bridgeEmail");
                    }
                    String localPass = FsmpBridgeService.getSecretPref(prefs, "localPass", "fsmp");
                    if (localPass.isEmpty()) localPass = "fsmp";
                    primaryBridgeEmail = bridgeEmail;
                    singleAddress = address;
                    accountsXml.append(buildK9sAccountXml(address, bridgeEmail, localPass));
                    exportedCount = 1;
                }

                String fileName = exportedCount > 1
                        ? "fsmp-thunderbird-all.k9s"
                        : "fsmp-thunderbird-" + singleAddress.replaceAll("[^a-zA-Z0-9._-]", "_") + ".k9s";

                String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                        + "<k9settings format=\"1\" version=\"101\">\n"
                        + "  <accounts>\n"
                        + accountsXml.toString()
                        + "  </accounts>\n"
                        + "</k9settings>\n";

                writeBytesToDownloads(fileName, xml.getBytes(StandardCharsets.UTF_8));

                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("fileName", fileName);
                out.put("bridgeEmail", primaryBridgeEmail);
                out.put("count", exportedCount);
                return out.toString();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public String exportThunderbirdK9sForAccount(String targetAddress) {
            try {
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                String cleanTarget = targetAddress != null ? targetAddress.trim().toLowerCase(Locale.ROOT) : "";
                JSONArray accounts = httpGetJsonArray("http://127.0.0.1:7780/api/accounts", adminToken);
                String accAddr = "";
                String accBridge = "";
                String accPass = "";
                if (accounts != null) {
                    for (int i = 0; i < accounts.length(); i++) {
                        JSONObject acc = accounts.getJSONObject(i);
                        if (cleanTarget.equals(acc.optString("address", "").toLowerCase(Locale.ROOT))) {
                            accAddr = acc.getString("address");
                            accBridge = acc.optString("bridgeEmail", toBridgeEmail(accAddr));
                            accPass = acc.optString("localPassword", "fsmp");
                            break;
                        }
                    }
                }
                if (accAddr.isEmpty()) {
                    return "{\"error\":\"Account not found on active bridge\"}";
                }
                String safeName = accAddr.replaceAll("[^a-zA-Z0-9._-]", "_");
                String fileName = "fsmp-thunderbird-" + safeName + ".k9s";
                String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                        + "<k9settings format=\"1\" version=\"101\">\n"
                        + "  <accounts>\n"
                        + buildK9sAccountXml(accAddr, accBridge, accPass)
                        + "  </accounts>\n"
                        + "</k9settings>\n";
                writeBytesToDownloads(fileName, xml.getBytes(StandardCharsets.UTF_8));
                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("fileName", fileName);
                out.put("bridgeEmail", accBridge);
                return out.toString();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public String saveTextToDownloads(String fileName, String content) {
            try {
                String cleanName = fileName.replaceAll("[^a-zA-Z0-9._-]", "_");
                writeBytesToDownloads(cleanName, content.getBytes(StandardCharsets.UTF_8));
                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("fileName", cleanName);
                return out.toString();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public void saveFileToCloudPicker(String fileName, String content, String mimeType) {
            String cleanName = (fileName != null ? fileName : "fsmp-mail-backup.fsmp-vault")
                    .replaceAll("[^a-zA-Z0-9._-]", "_");
            pendingCloudFileName = cleanName;
            pendingCloudContent = content != null ? content : "";
            runOnUiThread(() -> {
                try {
                    Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType((mimeType != null && !mimeType.trim().isEmpty()) ? mimeType.trim() : "application/json");
                    intent.putExtra(Intent.EXTRA_TITLE, cleanName);
                    startActivityForResult(intent, REQ_CREATE_DOC);
                } catch (Exception e) {
                    if (webView != null) {
                        webView.post(() -> webView.evaluateJavascript(
                                "if(window.onNativeCloudSaved)window.onNativeCloudSaved(false," + JSONObject.quote(e.getMessage()) + ");",
                                null
                        ));
                    }
                }
            });
        }

        @JavascriptInterface
        public String downloadAttachmentToDownloads(String account, String msgId, int idx, String fileName) {
            HttpURLConnection conn = null;
            try {
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                String adminToken = FsmpBridgeService.ensureAdminToken(prefs);
                String encMsg = URLEncoder.encode(msgId != null ? msgId : "", "UTF-8").replace("+", "%20");
                String encAcc = URLEncoder.encode(account != null ? account : "", "UTF-8");
                URL u = new URL("http://127.0.0.1:7780/api/messages/" + encMsg + "/attachments/" + idx + "?account=" + encAcc);
                conn = (HttpURLConnection) u.openConnection();
                conn.setConnectTimeout(4000);
                conn.setReadTimeout(20000);
                if (adminToken != null && !adminToken.isEmpty()) {
                    conn.setRequestProperty("Authorization", "Bearer " + adminToken);
                }
                int code = conn.getResponseCode();
                if (code != 200) {
                    return "{\"error\":\"Attachment fetch failed (HTTP " + code + ")\"}";
                }
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try (InputStream is = conn.getInputStream()) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = is.read(buf)) != -1) {
                        baos.write(buf, 0, n);
                    }
                }
                String rawName = (fileName != null && !fileName.trim().isEmpty()) ? fileName : "attachment.bin";
                String cleanName = rawName.replaceAll("[^a-zA-Z0-9._-]", "_");
                writeBytesToDownloads(cleanName, baos.toByteArray());
                JSONObject out = new JSONObject();
                out.put("ok", true);
                out.put("fileName", cleanName);
                return out.toString();
            } catch (Exception e) {
                return jsonError(e.getMessage());
            } finally {
                if (conn != null) conn.disconnect();
            }
        }

        @JavascriptInterface
        public String markConfiguredFromDaemon(String primaryAddress, String seedHex, String relayCsv, String lanIp) {
            try {
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                SharedPreferences.Editor ed = prefs.edit().putBoolean("configured", true);
                if (primaryAddress != null && !primaryAddress.trim().isEmpty()) {
                    ed.putString("address", primaryAddress.trim().toLowerCase(Locale.ROOT));
                }
                if (seedHex != null && seedHex.trim().matches("^[0-9a-fA-F]{64}$")) {
                    FsmpBridgeService.putSecretPref(prefs, "seedHex", seedHex.trim().toLowerCase(Locale.ROOT));
                }
                if (relayCsv != null && !relayCsv.trim().isEmpty()) {
                    ed.putString("relayUrl", relayCsv.trim());
                }
                if (lanIp != null && !lanIp.trim().isEmpty()) {
                    ed.putString("lanIp", lanIp.trim());
                }
                ed.apply();
                FsmpKeepaliveJobService.schedule(MainActivity.this);
                return "{\"ok\":true}";
            } catch (Exception e) {
                return jsonError(e.getMessage());
            }
        }

        @JavascriptInterface
        public void pickCertificateFile(String purpose) {
            pendingPickPurpose = purpose != null ? purpose : "";
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_PICK_CERT);
        }

        @JavascriptInterface
        public void requestBatteryUnrestricted() {
            try {
                if (Build.VERSION.SDK_INT >= 23) {
                    Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                    i.setData(Uri.parse("package:" + getPackageName()));
                    startActivity(i);
                }
            } catch (Exception ignored) {
            }
        }

        @JavascriptInterface
        public void openAutostartSettings() {
            Intent[] candidates = new Intent[]{
                    new Intent("miui.intent.action.OP_AUTO_START").addCategory(Intent.CATEGORY_DEFAULT),
                    new Intent().setComponent(new ComponentName(
                            "com.miui.securitycenter",
                            "com.miui.permcenter.autostart.AutoStartManagementActivity")),
                    new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                            .setData(Uri.parse("package:" + getPackageName()))
            };
            for (Intent candidate : candidates) {
                try {
                    candidate.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(candidate);
                    return;
                } catch (Exception ignored) {
                }
            }
        }
    }

    private void writeBytesToDownloads(String fileName, byte[] bytes) throws Exception {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentResolver resolver = getContentResolver();
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.Downloads.DISPLAY_NAME, fileName);
            cv.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
            cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
            Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            if (uri == null) throw new Exception("Could not create file in Downloads");
            try (OutputStream os = resolver.openOutputStream(uri)) {
                if (os == null) throw new Exception("Failed opening Downloads stream");
                os.write(bytes);
            }
        } else {
            File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            try (FileOutputStream fos = new FileOutputStream(new File(dir, fileName))) {
                fos.write(bytes);
            }
        }
    }

    private static String buildK9sAccountXml(String address, String bridgeEmail, String localPass) {
        String accountUuid = UUID.nameUUIDFromBytes(("fsmp:" + address).getBytes(StandardCharsets.UTF_8)).toString();
        String pass = (localPass == null || localPass.isEmpty()) ? "fsmp" : localPass;
        return "    <account uuid=\"" + xmlEsc(accountUuid) + "\">\n"
                + "      <name>FSMP (" + xmlEsc(address) + ")</name>\n"
                + "      <incoming-server type=\"IMAP\">\n"
                + "        <host>127.0.0.1</host>\n"
                + "        <port>1143</port>\n"
                + "        <connection-security>NONE</connection-security>\n"
                + "        <authentication-type>PLAIN</authentication-type>\n"
                + "        <username>" + xmlEsc(bridgeEmail) + "</username>\n"
                + "        <password>" + xmlEsc(pass) + "</password>\n"
                + "      </incoming-server>\n"
                + "      <outgoing-server type=\"SMTP\">\n"
                + "        <host>127.0.0.1</host>\n"
                + "        <port>1025</port>\n"
                + "        <connection-security>NONE</connection-security>\n"
                + "        <authentication-type>PLAIN</authentication-type>\n"
                + "        <username>" + xmlEsc(bridgeEmail) + "</username>\n"
                + "        <password>" + xmlEsc(pass) + "</password>\n"
                + "      </outgoing-server>\n"
                + "      <settings>\n"
                + "        <value key=\"sentFolderName\">Sent</value>\n"
                + "        <value key=\"trashFolderName\">Trash</value>\n"
                + "        <value key=\"draftsFolderName\">Drafts</value>\n"
                + "        <value key=\"archiveFolderName\">Archive</value>\n"
                + "      </settings>\n"
                + "      <identities>\n"
                + "        <identity>\n"
                + "          <name>" + xmlEsc(address) + "</name>\n"
                + "          <email>" + xmlEsc(bridgeEmail) + "</email>\n"
                + "        </identity>\n"
                + "      </identities>\n"
                + "    </account>\n";
    }

    private static JSONArray httpGetJsonArray(String urlStr, String adminToken) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setConnectTimeout(600);
            conn.setReadTimeout(1200);
            if (adminToken != null && !adminToken.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + adminToken);
            }
            if (conn.getResponseCode() != 200) return null;
            try (InputStream is = conn.getInputStream()) {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[2048];
                int n;
                while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
                return new JSONArray(new String(baos.toByteArray(), StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static JSONObject httpGetJson(String urlStr, String adminToken) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(urlStr).openConnection();
            conn.setConnectTimeout(600);
            conn.setReadTimeout(1200);
            if (adminToken != null && !adminToken.isEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer " + adminToken);
            }
            if (conn.getResponseCode() != 200) return null;
            try (InputStream is = conn.getInputStream()) {
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                byte[] buf = new byte[2048];
                int n;
                while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
                return new JSONObject(new String(baos.toByteArray(), StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String toBridgeEmail(String address) {
        if (address.startsWith("p:")) {
            String rest = address.substring(2).replace('#', '.');
            return rest + "@p.fsmp";
        }
        if (address.startsWith("o:") && address.contains("@")) {
            String rest = address.substring(2);
            int idx = rest.indexOf('@');
            return rest.substring(0, idx) + "@" + rest.substring(idx + 1) + ".o.fsmp";
        }
        return "user@p.fsmp";
    }

    private static String xmlEsc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
