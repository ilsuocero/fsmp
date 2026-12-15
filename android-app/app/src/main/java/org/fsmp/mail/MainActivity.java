package org.fsmp.mail;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.os.Bundle;
import android.util.Base64;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;

public class MainActivity extends Activity {
    private WebView webView;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Hardware screen-capture & AI scraper isolation
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );

        webView = new WebView(this);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setAllowFileAccess(true);
        ws.setAllowFileAccessFromFileURLs(true);
        ws.setAllowUniversalAccessFromFileURLs(true);
        webView.setWebViewClient(new WebViewClient());
        webView.addJavascriptInterface(new FsmpNativeNet(), "FsmpNativeNet");

        setContentView(webView);
        webView.loadUrl("file:///android_asset/www/index.html");
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    public static final class FsmpNativeNet {
        @JavascriptInterface
        public String request(String method, String urlStr, String headersJson, String bodyBase64, String lanIpOverride) {
            HttpURLConnection conn = null;
            try {
                URL orig = new URL(urlStr);
                String origHost = orig.getHost();
                String targetUrlStr = urlStr;

                // Bypass Android Private DNS for .lan / .local when LAN IP override is configured
                if (lanIpOverride != null && !lanIpOverride.isEmpty()
                        && "http".equalsIgnoreCase(orig.getProtocol())
                        && (origHost.endsWith(".lan") || origHost.endsWith(".local"))) {
                    int port = orig.getPort();
                    String filePart = orig.getFile();
                    String portSuffix = (port != -1) ? (":" + port) : "";
                    targetUrlStr = "http://" + lanIpOverride + portSuffix + filePart;
                }

                URL target = new URL(targetUrlStr);
                conn = (HttpURLConnection) target.openConnection();
                conn.setRequestMethod(method);
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(15000);

                if (!targetUrlStr.equals(urlStr)) {
                    int port = orig.getPort();
                    conn.setRequestProperty("Host", (port != -1) ? (origHost + ":" + port) : origHost);
                }

                if (headersJson != null && !headersJson.isEmpty()) {
                    JSONObject hdrs = new JSONObject(headersJson);
                    Iterator<String> keys = hdrs.keys();
                    while (keys.hasNext()) {
                        String k = keys.next();
                        conn.setRequestProperty(k, hdrs.getString(k));
                    }
                }

                if (bodyBase64 != null && !bodyBase64.isEmpty()
                        && ("POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method))) {
                    byte[] payload = Base64.decode(bodyBase64, Base64.DEFAULT);
                    conn.setDoOutput(true);
                    conn.setFixedLengthStreamingMode(payload.length);
                    try (OutputStream os = conn.getOutputStream()) {
                        os.write(payload);
                    }
                }

                int status = conn.getResponseCode();
                InputStream is = (status >= 200 && status < 400) ? conn.getInputStream() : conn.getErrorStream();
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                if (is != null) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = is.read(buf)) != -1) {
                        baos.write(buf, 0, n);
                    }
                    is.close();
                }

                JSONObject out = new JSONObject();
                out.put("status", status);
                out.put("bodyText", new String(baos.toByteArray(), StandardCharsets.UTF_8));
                return out.toString();
            } catch (Exception e) {
                try {
                    JSONObject err = new JSONObject();
                    err.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
                    return err.toString();
                } catch (Exception ignored) {
                    return "{\"error\":\"Network error\"}";
                }
            } finally {
                if (conn != null) conn.disconnect();
            }
        }
    }
}
