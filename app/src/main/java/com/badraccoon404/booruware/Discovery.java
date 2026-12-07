// BooruWare for Android - Copyright (c) 2026 Badraccoon404. All rights reserved.
package com.badraccoon404.booruware;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Handler;
import android.os.Looper;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Finds BooruWare PCs on the home network. BooruWare's phone access listens on port 8766 (or the next
 * free port), so every address of the phone's own network is asked "/api/hello" on those ports.
 * This only works on the home Wi-Fi, needs nothing extra on the PC (no extra firewall rule), and also
 * works when the router blocks broadcasts.
 */
public class Discovery {

    public interface Listener {
        void onFound(Pc pc);
    }

    public interface Done {
        void onDone();
    }

    /** One BooruWare PC: what /api/hello said about it. */
    public static class Pc {
        public final String id, name, host, ca;
        public final int port;
        public final boolean https;

        public Pc(String id, String name, String host, int port, boolean https, String ca) {
            this.id = id == null ? "" : id;
            this.name = name == null || name.isEmpty() ? host : name;
            this.host = host;
            this.port = port;
            this.https = https;
            this.ca = ca == null ? "" : ca;
        }

        public String url() {
            return (https ? "https://" : "http://") + host + ":" + port;
        }

        public String key() {
            return id.isEmpty() ? host + ":" + port : id;
        }
    }

    public static final int[] PORTS = {8766, 8767, 8768, 8769, 8770};

    private final Context ctx;
    private final Listener listener;
    private final Done done;
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile boolean running = false;
    private ExecutorService pool;

    public Discovery(Context ctx, Listener listener, Done done) {
        this.ctx = ctx.getApplicationContext();
        this.listener = listener;
        this.done = done;
    }

    public void start(String firstHost, int firstPort) {
        if (running) return;
        running = true;
        new Thread(() -> scan(firstHost, firstPort)).start();
    }

    public void stop() {
        running = false;
        if (pool != null) pool.shutdownNow();
    }

    private void deliver(Pc pc) {
        main.post(() -> {
            if (running) listener.onFound(pc);
        });
    }

    // ---------------------------------------------------------------- the scan
    private void scan(String firstHost, int firstPort) {
        List<String> hosts = new ArrayList<>();
        Set<String> mine = new LinkedHashSet<>();
        for (String prefix : localPrefixes(mine)) {
            for (int i = 1; i < 255; i++) {
                String h = prefix + i;
                if (!mine.contains(h)) hosts.add(h);
            }
        }
        pool = Executors.newFixedThreadPool(48);
        AtomicInteger left = new AtomicInteger(0);
        // the last known address first, then port 8766 on every address, then the other ports
        if (firstHost != null && firstPort > 0) submit(firstHost, firstPort, left);
        for (int port : PORTS)
            for (String h : hosts) submit(h, port, left);
        pool.shutdown();
        try {
            pool.awaitTermination(40, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {
        }
        if (running && done != null) main.post(() -> {
            if (running) done.onDone();
        });
    }

    private void submit(String host, int port, AtomicInteger left) {
        left.incrementAndGet();
        try {
            pool.execute(() -> {
                try {
                    if (running) probe(host, port);
                } finally {
                    left.decrementAndGet();
                }
            });
        } catch (Exception ignored) {
        }
    }

    private void probe(String host, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), 350);
        } catch (Exception e) {
            return;                                          // nothing listens there
        }
        Pc pc = ask(host, port);
        if (pc != null) deliver(pc);
    }

    /** Asks one address who it is (https first, then http). Only the public /api/hello is read. */
    public static Pc ask(String host, int port) {
        for (boolean https : new boolean[]{true, false}) {
            JSONObject j = hello((https ? "https://" : "http://") + host + ":" + port, 2500);
            if (j != null) return new Pc(j.optString("id"), j.optString("name"), host, port, https, j.optString("ca"));
        }
        return null;
    }

    /** GET /api/hello. For https any certificate is accepted here: hello holds nothing secret, and the PC is
     *  only trusted after the pairing code was checked (see MainActivity). */
    public static JSONObject hello(String base, int timeout) {
        try {
            HttpURLConnection c = (HttpURLConnection) new URL(base + "/api/hello").openConnection();
            if (c instanceof HttpsURLConnection) {
                ((HttpsURLConnection) c).setSSLSocketFactory(trustAll());
                ((HttpsURLConnection) c).setHostnameVerifier(ANY_HOST);
            }
            c.setConnectTimeout(timeout);
            c.setReadTimeout(timeout);
            if (c.getResponseCode() != 200) return null;
            JSONObject j = new JSONObject(new String(read(c.getInputStream(), 65536), StandardCharsets.UTF_8));
            return "BooruWare".equals(j.optString("app")) ? j : null;
        } catch (Exception e) {
            return null;
        }
    }

    public static final HostnameVerifier ANY_HOST = (h, s) -> true;

    public static SSLSocketFactory trustAll() throws Exception {
        TrustManager tm = new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] c, String a) { }
            @Override public void checkServerTrusted(X509Certificate[] c, String a) { }
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{tm}, null);
        return ctx.getSocketFactory();
    }

    public static byte[] read(InputStream in, int max) throws Exception {
        try (InputStream i = in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = i.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > max) break;
            }
            return out.toByteArray();
        }
    }

    // ---------------------------------------------------------------- the phone's own network
    /** "192.168.1." for every home network (Wi-Fi or Ethernet) the phone is on. */
    private List<String> localPrefixes(Set<String> mine) {
        List<String> out = new ArrayList<>();
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) continue;
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp == null) continue;
                for (LinkAddress la : lp.getLinkAddresses()) {
                    InetAddress a = la.getAddress();
                    if (!(a instanceof Inet4Address) || a.isLoopbackAddress() || !a.isSiteLocalAddress()) continue;
                    String ip = a.getHostAddress();
                    mine.add(ip);
                    String p = ip.substring(0, ip.lastIndexOf('.') + 1);
                    if (!out.contains(p)) out.add(p);
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    public static boolean onHomeNetwork(Context ctx) {
        Set<String> mine = new LinkedHashSet<>();
        return !new Discovery(ctx, pc -> { }, null).localPrefixes(mine).isEmpty();
    }
}
