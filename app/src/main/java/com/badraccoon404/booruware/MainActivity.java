// BooruWare for Android - Copyright (c) 2026 Badraccoon404. All rights reserved.
package com.badraccoon404.booruware;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * BooruWare phone app: finds the BooruWare PC on the home network, remembers it, and shows BooruWare
 * full screen. With encryption on (the default in BooruWare), the app only trusts certificates made by
 * that PC's own BooruWare certificate authority, which is confirmed once with a pairing code.
 */
public class MainActivity extends Activity {

    private static final int BG = Color.parseColor("#0E0F13");
    private static final int PANEL = Color.parseColor("#1D1F27");
    private static final int TEXT = Color.parseColor("#E7E8EF");
    private static final int MUTED = Color.parseColor("#8C90A4");
    private static final int ACCENT = Color.parseColor("#FF5F8F");
    private static final String COPYRIGHT = "© 2026 Badraccoon404";

    private final Handler main = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private FrameLayout root;
    private WebView web;
    private View customView;
    private WebChromeClient.CustomViewCallback customCallback;
    private Discovery discovery;
    private String currentUrl;
    private final Map<String, Discovery.Pc> found = new LinkedHashMap<>();

    // ================================================================ start
    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        prefs = getSharedPreferences("booruware", MODE_PRIVATE);
        root = new FrameLayout(this);
        root.setBackgroundColor(BG);
        setContentView(root);
        connectToSavedPc();
    }

    private String savedUrl() { return prefs.getString("pc_url", null); }
    private String savedName() { return prefs.getString("pc_name", "your PC"); }

    /** Try the remembered PC at its last address; if it moved (new address or port), look for it on the network. */
    private void connectToSavedPc() {
        String url = savedUrl();
        if (url == null) {
            showPicker(null);
            return;
        }
        String id = prefs.getString("pc_id", "");
        showStatus("Connecting to " + savedName() + "…", true);
        new Thread(() -> {
            Uri u = Uri.parse(url);
            Discovery.Pc pc = Discovery.ask(u.getHost(), u.getPort());
            main.post(() -> {
                if (pc != null && (id.isEmpty() || id.equals(pc.id))) choose(pc, true);
                else searchFor(id, savedName(), u.getHost(), u.getPort());
            });
        }).start();
    }

    // ---------------------------------------------------------------- certificates
    /** The PC's own certificate authority, saved when pairing (null = not paired with encryption). */
    private X509Certificate savedCa() {
        String b64 = prefs.getString("pc_ca", null);
        if (b64 == null || b64.isEmpty()) return null;
        try {
            return parseCert(Base64.decode(b64, Base64.NO_WRAP));
        } catch (Exception e) {
            return null;
        }
    }

    private static X509Certificate parseCert(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    }

    /** True if the server's certificate was made by the paired PC's certificate authority. */
    private static boolean signedBy(X509Certificate leaf, X509Certificate ca) {
        if (leaf == null || ca == null) return false;
        try {
            if (leaf.getEncoded().length == ca.getEncoded().length && MessageDigest.isEqual(leaf.getEncoded(), ca.getEncoded())) return true;
            PublicKey key = ca.getPublicKey();
            leaf.verify(key);
            leaf.checkValidity();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String sha256(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02X", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** The six-digit code BooruWare shows in Settings › Phone & devices (made from the same fingerprint). */
    private static String pairCode(String fp) {
        if (fp == null || fp.length() < 8) return "";
        String s = String.format(Locale.ROOT, "%06d", Long.parseLong(fp.substring(0, 8), 16) % 1000000L);
        return s.substring(0, 3) + " " + s.substring(3);
    }

    /** Downloads the PC's certificate authority (BooruWare-CA.cer). Checked against the pairing code afterwards. */
    private static byte[] fetchCa(Discovery.Pc pc) {
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL(pc.url() + "/BooruWare-CA.cer").openConnection();
            c.setSSLSocketFactory(Discovery.trustAll());
            c.setHostnameVerifier(Discovery.ANY_HOST);
            c.setConnectTimeout(4000);
            c.setReadTimeout(6000);
            if (c.getResponseCode() != 200) return null;
            byte[] der = Discovery.read(c.getInputStream(), 65536);
            // the certificate the PC used for this connection must be one of this authority's
            java.security.cert.Certificate[] chain = c.getServerCertificates();
            if (chain.length == 0 || !signedBy((X509Certificate) chain[0], parseCert(der))) return null;
            return der;
        } catch (Exception e) {
            return null;
        }
    }

    // ---------------------------------------------------------------- connecting
    /** Connect to a PC found on the network (or typed in). New PCs are paired with a code first. */
    private void choose(Discovery.Pc pc, boolean quiet) {
        stopDiscovery();
        if (!pc.https) {                                   // encryption is switched off in BooruWare
            savePc(pc, null);
            openWeb(pc.url());
            return;
        }
        X509Certificate known = pc.id.equals(prefs.getString("pc_id", "")) ? savedCa() : null;
        if (known != null) {
            try {
                if (sha256(known.getEncoded()).equalsIgnoreCase(pc.ca)) {
                    savePc(pc, known.getEncoded());
                    openWeb(pc.url());
                    return;
                }
            } catch (Exception ignored) {
            }
        }
        if (!quiet || known == null) showStatus("Connecting to " + pc.name + "…", true);
        final X509Certificate prev = known;
        new Thread(() -> {
            byte[] der = fetchCa(pc);
            main.post(() -> pair(pc, der, prev != null));
        }).start();
    }

    private void pair(Discovery.Pc pc, byte[] der, boolean changed) {
        if (der == null) {
            showPicker("Couldn't connect securely to " + pc.name + ". Make sure BooruWare is running there with phone access on.");
            return;
        }
        String fp = sha256(der);
        String msg = "Check that BooruWare on " + pc.name + " shows this pairing code in Settings › Phone & devices "
                + "(under “The BooruWare app for Android”):\n\n" + pairCode(fp) + "\n\nIf it matches, this really is your PC.";
        if (changed) {
            msg = "⚠ The security certificate of " + pc.name + " has changed since you paired it. That is only "
                    + "expected if BooruWare was reinstalled or its data folder was removed.\n\n" + msg;
        }
        new AlertDialog.Builder(this)
                .setTitle("Pair with " + pc.name)
                .setMessage(msg)
                .setPositiveButton("Codes match", (d, w) -> {
                    savePc(pc, der);
                    openWeb(pc.url());
                })
                .setNegativeButton("Cancel", (d, w) -> showPicker(null))
                .setCancelable(false)
                .show();
    }

    /** The PC's address changed (or it was off): look for it by its id. */
    private void searchFor(String id, String name, String lastHost, int lastPort) {
        showStatus("Looking for " + name + " on your Wi-Fi…", true);
        stopDiscovery();
        final boolean[] done = {false};
        discovery = new Discovery(this, pc -> {
            if (!done[0] && (id.isEmpty() || id.equals(pc.id))) {
                done[0] = true;
                choose(pc, true);
            }
        }, () -> {
            if (!done[0]) {
                done[0] = true;
                showOffline();
            }
        });
        discovery.start(lastHost, lastPort);
    }

    private void savePc(Discovery.Pc pc, byte[] caDer) {
        SharedPreferences.Editor e = prefs.edit().putString("pc_id", pc.id).putString("pc_url", pc.url())
                .putString("pc_name", pc.name);
        e.putString("pc_ca", caDer == null ? "" : Base64.encodeToString(caDer, Base64.NO_WRAP));
        e.apply();
    }

    private void stopDiscovery() {
        if (discovery != null) discovery.stop();
        discovery = null;
    }

    // ================================================================ screens
    private TextView text(String s, float sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private Button button(String s, boolean primary) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTextColor(primary ? Color.WHITE : TEXT);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(12));
        g.setColor(primary ? ACCENT : PANEL);
        b.setBackground(g);
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        return b;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout page() {
        clearWeb();
        root.removeAllViews();
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(24), dp(64), dp(24), dp(24));
        sv.addView(col);
        root.addView(sv);
        TextView logo = text("BooruWare", 34, ACCENT, true);
        col.addView(logo);
        col.addView(text("Your booru library, on your phone", 15, MUTED, false));
        return col;
    }

    private void addGap(LinearLayout col, int h) {
        View v = new View(this);
        col.addView(v, new LinearLayout.LayoutParams(1, dp(h)));
    }

    private void showStatus(String msg, boolean spinner) {
        LinearLayout col = page();
        addGap(col, 40);
        if (spinner) {
            ProgressBar pb = new ProgressBar(this);
            col.addView(pb, new LinearLayout.LayoutParams(dp(48), dp(48)));
            addGap(col, 16);
        }
        col.addView(text(msg, 16, TEXT, false));
    }

    /** PCs found on the network, plus typing an address by hand. */
    private void showPicker(String note) {
        LinearLayout col = page();
        addGap(col, 28);
        if (note != null) {
            col.addView(text(note, 14, MUTED, false));
            addGap(col, 18);
        }
        col.addView(text("PCs on your Wi-Fi", 18, TEXT, true));
        addGap(col, 10);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        col.addView(list);
        TextView searching = text("Searching…", 14, MUTED, false);
        list.addView(searching);

        found.clear();
        stopDiscovery();
        if (!Discovery.onHomeNetwork(this)) {
            searching.setText("This phone doesn't seem to be on a Wi-Fi network. Connect it to the same Wi-Fi as the PC.");
        } else {
            discovery = new Discovery(this, pc -> {
                if (found.containsKey(pc.key())) return;
                found.put(pc.key(), pc);
                list.removeView(searching);
                Button b = button("🖥  " + pc.name + "\n" + pc.host + (pc.https ? "  ·  🔒" : ""), false);
                b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
                b.setOnClickListener(v -> choose(pc, false));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                lp.bottomMargin = dp(10);
                list.addView(b, lp);
            }, () -> {
                if (found.isEmpty() && searching.getParent() != null)
                    searching.setText("No PC found. Check that BooruWare is running on the PC with "
                            + "Settings › Phone & devices › Allow phones switched on, that the PC's network is set to "
                            + "Private in Windows, and that this phone is on the same Wi-Fi (not a guest network). "
                            + "Or type the address BooruWare shows on that settings page.");
            });
            discovery.start(null, 0);
        }

        addGap(col, 18);
        Button again = button("↻  Search again", false);
        again.setOnClickListener(v -> showPicker(null));
        col.addView(again);

        addGap(col, 28);
        col.addView(text("Or type the address", 16, TEXT, true));
        addGap(col, 8);
        EditText addr = new EditText(this);
        addr.setHint("e.g. 192.168.1.20:8766");
        addr.setTextColor(TEXT);
        addr.setHintTextColor(MUTED);
        addr.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        addr.setSingleLine(true);
        col.addView(addr);
        Button go = button("Connect", true);
        go.setOnClickListener(v -> manualConnect(addr.getText().toString().trim()));
        addGap(col, 8);
        col.addView(go);

        addGap(col, 36);
        TextView foot = text("For adults (18+) only  ·  " + COPYRIGHT + "  ·  v" + versionName(), 12, MUTED, false);
        foot.setGravity(Gravity.CENTER);
        col.addView(foot);
    }

    private void manualConnect(String raw) {
        if (raw.isEmpty()) return;
        String hp = raw.replaceFirst("^https?://", "");
        int slash = hp.indexOf('/');
        if (slash >= 0) hp = hp.substring(0, slash);
        String host = hp;
        int port = 8766;
        int colon = hp.lastIndexOf(':');
        if (colon > 0) {
            host = hp.substring(0, colon);
            try {
                port = Integer.parseInt(hp.substring(colon + 1));
            } catch (Exception ignored) {
            }
        }
        final String h = host;
        final int p = port;
        showStatus("Connecting to " + h + "…", true);
        new Thread(() -> {
            Discovery.Pc pc = Discovery.ask(h, p);
            main.post(() -> {
                if (pc == null) showPicker("Couldn't reach BooruWare at " + h + ":" + p + ".");
                else choose(pc, false);
            });
        }).start();
    }

    private String versionName() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "?";
        }
    }

    // ================================================================ BooruWare itself
    private void clearWeb() {
        if (web != null) {
            root.removeView(web);
            web.destroy();
            web = null;
        }
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }

    private void openWeb(String url) {
        stopDiscovery();
        clearWeb();
        root.removeAllViews();
        currentUrl = url;
        final String pcHost = Uri.parse(url).getHost();
        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setSupportMultipleWindows(false);
        s.setUserAgentString(s.getUserAgentString() + " BooruWareApp/" + versionName());
        CookieManager.getInstance().setAcceptCookie(true);
        web.setBackgroundColor(BG);
        web.addJavascriptInterface(new Bridge(), "BooruWareApp");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                if (pcHost != null && pcHost.equals(u.getHost())) return false;
                // other websites (a post's page, the support page) open in the phone's browser
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, u));
                } catch (Exception ignored) {
                }
                return true;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest req, WebResourceError err) {
                if (req.isForMainFrame()) main.post(() -> showOffline());
            }

            @Override
            public void onPageFinished(WebView view, String u) {
                CookieManager.getInstance().flush();
            }

            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                // BooruWare's certificate comes from the PC itself, not from a certificate company, so Android
                // can't vouch for it. It is accepted only if the paired PC's own authority made it.
                X509Certificate leaf = certOf(error.getCertificate());
                if (signedBy(leaf, savedCa())) {
                    handler.proceed();
                } else {
                    handler.cancel();
                    main.post(() -> showPicker("⚠ The PC's security certificate didn't match the paired one, so "
                            + "BooruWare didn't connect. Choose your PC again to pair it again."));
                }
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onShowCustomView(View view, CustomViewCallback callback) {
                enterFullscreen(view, callback);
            }

            @Override
            public void onHideCustomView() {
                exitFullscreen();
            }
        });
        root.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        web.loadUrl(url + "/");
    }

    private static X509Certificate certOf(SslCertificate c) {
        try {
            if (android.os.Build.VERSION.SDK_INT >= 29) return c.getX509Certificate();
            Bundle b = SslCertificate.saveState(c);
            byte[] der = b == null ? null : b.getByteArray("x509-certificate");
            return der == null ? null : parseCert(der);
        } catch (Exception e) {
            return null;
        }
    }

    private void showOffline() {
        LinearLayout col = page();
        addGap(col, 30);
        col.addView(text("Can't reach " + savedName(), 20, TEXT, true));
        addGap(col, 8);
        col.addView(text("BooruWare needs to be running on the PC with Settings › Phone & devices › Allow phones "
                + "switched on, and this phone needs to be on the same Wi-Fi. If the PC is asleep, wake it up.", 14, MUTED, false));
        addGap(col, 20);
        Button retry = button("Try again", true);
        retry.setOnClickListener(v -> connectToSavedPc());
        col.addView(retry);
        addGap(col, 10);
        Button other = button("Choose another PC", false);
        other.setOnClickListener(v -> showPicker(null));
        col.addView(other);
    }

    // ---------------------------------------------------------------- full screen (videos, Goon Controller)
    private void enterFullscreen(View view, WebChromeClient.CustomViewCallback cb) {
        if (customView != null) {
            cb.onCustomViewHidden();
            return;
        }
        customView = view;
        customCallback = cb;
        root.addView(view, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        hideSystemBars(true);
    }

    private void exitFullscreen() {
        if (customView == null) return;
        root.removeView(customView);
        customView = null;
        if (customCallback != null) customCallback.onCustomViewHidden();
        customCallback = null;
        hideSystemBars(false);
    }

    private void hideSystemBars(boolean hide) {
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController c = getWindow().getInsetsController();
            if (c == null) return;
            if (hide) {
                c.hide(WindowInsets.Type.systemBars());
                c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            } else {
                c.show(WindowInsets.Type.systemBars());
            }
        } else {
            getWindow().getDecorView().setSystemUiVisibility(hide
                    ? View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                    | View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY : 0);
        }
    }

    // ---------------------------------------------------------------- talking with the page
    /** Functions BooruWare's page can call (window.BooruWareApp). */
    private class Bridge {
        /** Goon Controller sessions keep the screen on. */
        @JavascriptInterface
        public void keepAwake(boolean on) {
            main.post(() -> {
                if (on) getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                else getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            });
        }

        @JavascriptInterface
        public void switchPc() {
            main.post(() -> showPicker(null));
        }

        @JavascriptInterface
        public String version() {
            return versionName();
        }
    }

    @Override
    public void onBackPressed() {
        if (customView != null) {
            web.evaluateJavascript("document.exitFullscreen && document.exitFullscreen()", null);
            exitFullscreen();
            return;
        }
        if (web == null) {
            if (savedUrl() != null && currentUrl != null) openWeb(currentUrl);
            else super.onBackPressed();
            return;
        }
        web.evaluateJavascript("window.bwBack ? window.bwBack() : false", result -> {
            if (!"true".equals(result)) confirmExit();
        });
    }

    private void confirmExit() {
        new AlertDialog.Builder(this)
                .setMessage("Close BooruWare?")
                .setPositiveButton("Close", (d, w) -> finish())
                .setNegativeButton("Stay", null)
                .show();
    }

    @Override
    protected void onPause() {
        super.onPause();
        CookieManager.getInstance().flush();
    }

    @Override
    protected void onDestroy() {
        stopDiscovery();
        if (web != null) web.destroy();
        super.onDestroy();
    }
}
