package org.fsmp.mail;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.PowerManager;
import android.provider.MediaStore;
import android.provider.Settings;
import android.view.WindowManager;
import android.webkit.ConsoleMessage;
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

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import android.content.ContentValues;

public class MainActivity extends Activity {
    private static final int REQ_CAMERA_PERM = 2003;
    private static final int REQ_FILE_CHOOSER = 2004;
    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private PermissionRequest pendingPermissionRequest;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );

        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1001);
            }
        }

        SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
        prefs.edit().putBoolean("configured", true).apply();
        FsmpBridgeService.ensureAdminToken(prefs);
        FsmpKeepaliveJobService.schedule(this);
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
            public boolean onConsoleMessage(ConsoleMessage cm) {
                if (cm != null && cm.messageLevel() != ConsoleMessage.MessageLevel.LOG) {
                    FsmpBridgeService.appendLog(
                            "[js/" + cm.messageLevel() + "] " + cm.message()
                                    + " (" + cm.sourceId() + ":" + cm.lineNumber() + ")"
                    );
                }
                return super.onConsoleMessage(cm);
            }

            @Override
            public boolean onShowFileChooser(
                    WebView view,
                    ValueCallback<Uri[]> callback,
                    FileChooserParams params
            ) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                    filePathCallback = null;
                }
                filePathCallback = callback;
                try {
                    Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    intent.setType("*/*");
                    startActivityForResult(Intent.createChooser(intent, "Select file"), REQ_FILE_CHOOSER);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
            }

            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                runOnUiThread(() -> {
                    Uri origin = request.getOrigin();
                    boolean trusted = origin != null && (
                            "file".equals(origin.getScheme())
                                    || ("http".equals(origin.getScheme())
                                    && origin.getPort() == 7780
                                    && ("127.0.0.1".equals(origin.getHost()) || "localhost".equals(origin.getHost())))
                    );
                    if (!trusted) {
                        request.deny();
                        return;
                    }
                    if (Build.VERSION.SDK_INT >= 23
                            && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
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

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA_PERM && pendingPermissionRequest != null) {
            PermissionRequest req = pendingPermissionRequest;
            pendingPermissionRequest = null;
            boolean granted = grantResults != null && grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            if (granted) req.grant(req.getResources());
            else req.deny();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER && filePathCallback != null) {
            Uri[] results = null;
            if (resultCode == RESULT_OK && data != null) {
                if (data.getClipData() != null && data.getClipData().getItemCount() > 0) {
                    int n = data.getClipData().getItemCount();
                    results = new Uri[n];
                    for (int i = 0; i < n; i++) {
                        results[i] = data.getClipData().getItemAt(i).getUri();
                    }
                } else if (data.getData() != null) {
                    results = new Uri[]{data.getData()};
                }
            }
            filePathCallback.onReceiveValue(results);
            filePathCallback = null;
        }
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
        public String getAdminToken() {
            SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
            return FsmpBridgeService.ensureAdminToken(prefs);
        }

        @JavascriptInterface
        public String getShell() {
            return "android";
        }

        @JavascriptInterface
        public boolean isDaemonAlive() {
            return FsmpBridgeService.isDaemonAlive();
        }

        @JavascriptInterface
        public String getLogsJson() {
            return new JSONArray(FsmpBridgeService.getLogsSnapshot()).toString();
        }

        @JavascriptInterface
        public String copyToClipboard(String label, String text) {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText(label != null ? label : "FSMP", text != null ? text : ""));
            }
            return "{\"ok\":true}";
        }

        @JavascriptInterface
        public String saveBackupFile(String filename, String content) {
            JSONObject resp = new JSONObject();
            try {
                String safeName = (filename == null ? "fsmp-backup.json" : filename)
                        .replaceAll("[/\\\\:*?\"<>|]", "_");
                byte[] bytes = (content == null ? "" : content).getBytes(StandardCharsets.UTF_8);
                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues cv = new ContentValues();
                    cv.put(MediaStore.Downloads.DISPLAY_NAME, safeName);
                    cv.put(MediaStore.Downloads.MIME_TYPE, "application/json");
                    cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/FSMP-Recovery");
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                    if (uri == null) {
                        resp.put("ok", false);
                        resp.put("error", "MediaStore insert failed");
                        return resp.toString();
                    }
                    try (OutputStream os = getContentResolver().openOutputStream(uri)) {
                        if (os == null) throw new IllegalStateException("output stream unavailable");
                        os.write(bytes);
                    }
                    resp.put("ok", true);
                    resp.put("path", "Downloads/FSMP-Recovery/" + safeName);
                } else {
                    File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                    if (dir != null && !dir.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        dir.mkdirs();
                    }
                    File out = new File(dir != null ? dir : getFilesDir(), safeName);
                    try (FileOutputStream fos = new FileOutputStream(out)) {
                        fos.write(bytes);
                    }
                    resp.put("ok", true);
                    resp.put("path", out.getAbsolutePath());
                }
            } catch (Exception e) {
                try {
                    resp.put("ok", false);
                    resp.put("error", String.valueOf(e.getMessage()));
                } catch (Exception ignored) {}
            }
            return resp.toString();
        }

        @JavascriptInterface
        public String saveAttachmentFromUrl(String urlPath, String filename, String mimeType) {
            JSONObject resp = new JSONObject();
            HttpURLConnection conn = null;
            try {
                if (urlPath == null || !urlPath.startsWith("/api/messages/attachment/raw?")) {
                    resp.put("ok", false);
                    resp.put("error", "invalid local attachment URL");
                    return resp.toString();
                }
                String safeName = (filename == null ? "attachment" : filename)
                        .replaceAll("[/\\\\:*?\"<>|]", "_");
                String mime = (mimeType == null || mimeType.trim().isEmpty())
                        ? "application/octet-stream"
                        : mimeType.trim();
                SharedPreferences prefs = getSharedPreferences(FsmpBridgeService.PREFS_NAME, MODE_PRIVATE);
                String tok = FsmpBridgeService.ensureAdminToken(prefs);
                URL url = new URL("http://127.0.0.1:7780" + urlPath);
                conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(60000);
                conn.setRequestProperty("Authorization", "Bearer " + tok);
                int code = conn.getResponseCode();
                if (code != 200) {
                    resp.put("ok", false);
                    resp.put("error", "local bridge returned HTTP " + code);
                    return resp.toString();
                }
                byte[] buf = new byte[8192];
                if (Build.VERSION.SDK_INT >= 29) {
                    ContentValues cv = new ContentValues();
                    cv.put(MediaStore.Downloads.DISPLAY_NAME, safeName);
                    cv.put(MediaStore.Downloads.MIME_TYPE, mime);
                    cv.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/FSMP-Attachments");
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                    if (uri == null) {
                        resp.put("ok", false);
                        resp.put("error", "MediaStore insert failed");
                        return resp.toString();
                    }
                    try (InputStream is = conn.getInputStream();
                         OutputStream os = getContentResolver().openOutputStream(uri)) {
                        if (os == null) throw new IllegalStateException("output stream unavailable");
                        int n;
                        while ((n = is.read(buf)) != -1) {
                            os.write(buf, 0, n);
                        }
                    }
                    resp.put("ok", true);
                    resp.put("path", "Downloads/FSMP-Attachments/" + safeName);
                } else {
                    File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                    if (dir != null && !dir.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        dir.mkdirs();
                    }
                    File out = new File(dir != null ? dir : getFilesDir(), safeName);
                    try (InputStream is = conn.getInputStream();
                         FileOutputStream fos = new FileOutputStream(out)) {
                        int n;
                        while ((n = is.read(buf)) != -1) {
                            fos.write(buf, 0, n);
                        }
                    }
                    resp.put("ok", true);
                    resp.put("path", out.getAbsolutePath());
                }
            } catch (Exception e) {
                FsmpBridgeService.appendLog("[error] saveAttachmentFromUrl: " + e.getMessage());
                try {
                    resp.put("ok", false);
                    resp.put("error", String.valueOf(e.getMessage()));
                } catch (Exception ignored) {}
            } finally {
                if (conn != null) conn.disconnect();
            }
            return resp.toString();
        }

        @JavascriptInterface
        public String shareBackupFile(String filename, String content) {
            String safeName = (filename == null ? "fsmp-backup.json" : filename)
                    .replaceAll("[/\\\\:*?\"<>|]", "_");
            String body = content == null ? "" : content;
            runOnUiThread(() -> {
                try {
                    Intent send = new Intent(Intent.ACTION_SEND);
                    send.setType("text/plain");
                    send.putExtra(Intent.EXTRA_SUBJECT, safeName);
                    send.putExtra(Intent.EXTRA_TEXT, body);
                    startActivity(Intent.createChooser(send, "Share " + safeName));
                } catch (Exception ignored) {}
            });
            return "{\"ok\":true}";
        }

        @JavascriptInterface
        public boolean isBatteryUnrestricted() {
            if (Build.VERSION.SDK_INT >= 23) {
                PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
            }
            return true;
        }

        @JavascriptInterface
        public void requestBatteryUnrestricted() {
            if (Build.VERSION.SDK_INT >= 23) {
                try {
                    Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                    i.setData(Uri.parse("package:" + getPackageName()));
                    startActivity(i);
                } catch (Exception ignored) {
                }
            }
        }
    }
}
