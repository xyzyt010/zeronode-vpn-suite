package io.zeronode.vpn;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.FilterInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.zip.GZIPInputStream;

/**
 * Compact offline IP geolocation DB — the Android twin of the desktop
 * DB-IP pipeline.
 *
 * <p>One CSV holds <b>both IPv4 and IPv6</b> prefixes (the desktop database
 * ships both families in a single file too). Each line is either an IPv4 or
 * IPv6 CIDR network:</p>
 * <pre>
 *   1.0.0.0/24,AU,AUSTRALIA,NSW,Sydney,Google,AS15169,34.93,151.21
 *   2001:200::/32,JP,JAPAN,,Tokyo,NTT,AS4713,35.68,139.69
 * </pre>
 *
 * <p>When installed, lookups never touch the network. Three modes:</p>
 * <ul>
 *   <li>{@code off} — live APIs only;</li>
 *   <li>{@code offline} — local DB first, live APIs as fallback;</li>
 *   <li>{@code hybrid} — run both and show them side by side.</li>
 * </ul>
 */
final class OfflineIpDb {
    static final String MODE_OFF = "off";
    static final String MODE_OFFLINE = "offline";
    static final String MODE_HYBRID = "hybrid";

    private static final String PREFS = "offline_ip_db";
    private static final String KEY_MODE = "mode";
    private static final String KEY_ENABLED = "enabled"; // legacy
    private static final String KEY_VERSION = "version";
    private static final String KEY_UPDATED_AT = "updated_at";
    private static final String FILE_NAME = "ipv4-country.csv";

    // Maintained in this repository. The file may be replaced by a newer
    // DB-IP / ip-location-db export that keeps this CSV contract.
    private static final String DEFAULT_URL =
        "https://raw.githubusercontent.com/xyzyt010/zeronode-vpn-suite/main/apps/android-client/assets/ipdb/ipv4-country.csv";

    /** Streamed download progress: bytes read so far and total (or -1). */
    interface ProgressListener {
        void onProgress(long read, long total);
    }

    private static final class Entry {
        final boolean v6;
        final int prefix;
        final BigInteger network;
        final BigInteger mask;
        final String country;
        final String code;
        final String region;
        final String city;
        final String isp;
        final String asn;
        final double lat;
        final double lon;

        Entry(boolean v6, int prefix, BigInteger network, BigInteger mask,
              String country, String code, String region, String city,
              String isp, String asn, double lat, double lon) {
            this.v6 = v6;
            this.prefix = prefix;
            this.network = network;
            this.mask = mask;
            this.country = country;
            this.code = code;
            this.region = region;
            this.city = city;
            this.isp = isp;
            this.asn = asn;
            this.lat = lat;
            this.lon = lon;
        }
    }

    private static volatile Entry[] loaded = new Entry[0];
    private static volatile long loadedAt = 0L;

    private OfflineIpDb() {}

    // ── mode ──────────────────────────────────────────────────────────────

    static String mode(Context context) {
        SharedPreferences p = prefs(context);
        String m = p.getString(KEY_MODE, null);
        if (m == null) {
            // Migrate the old boolean switch.
            m = p.getBoolean(KEY_ENABLED, false) ? MODE_OFFLINE : MODE_OFF;
        }
        if (MODE_HYBRID.equals(m)) return MODE_HYBRID;
        if (MODE_OFFLINE.equals(m)) return MODE_OFFLINE;
        return MODE_OFF;
    }

    static void setMode(Context context, String mode) {
        String m = MODE_HYBRID.equals(mode) ? MODE_HYBRID
            : MODE_OFFLINE.equals(mode) ? MODE_OFFLINE : MODE_OFF;
        prefs(context).edit().putString(KEY_MODE, m)
            .putBoolean(KEY_ENABLED, !MODE_OFF.equals(m)).apply();
    }

    static boolean enabled(Context context) {
        return !MODE_OFF.equals(mode(context));
    }

    static void setEnabled(Context context, boolean enabled) {
        setMode(context, enabled ? MODE_OFFLINE : MODE_OFF);
    }

    static boolean hybrid(Context context) {
        return MODE_HYBRID.equals(mode(context));
    }

    static String modeLabel(Context context) {
        String m = mode(context);
        if (MODE_HYBRID.equals(m)) return "Hybrid (compare)";
        if (MODE_OFFLINE.equals(m)) return "Offline only";
        return "Off";
    }

    // ── files ─────────────────────────────────────────────────────────────

    static String version(Context context) {
        return prefs(context).getString(KEY_VERSION, "");
    }

    static long updatedAt(Context context) {
        return prefs(context).getLong(KEY_UPDATED_AT, 0L);
    }

    static File file(Context context) {
        return new File(context.getFilesDir(), "ipdb/" + FILE_NAME);
    }

    static boolean hasDatabase(Context context) {
        File f = file(context);
        return f.isFile() && f.length() > 0;
    }

    static long databaseSize(Context context) {
        File f = file(context);
        return f.isFile() ? f.length() : 0L;
    }

    static String databaseSizeText(Context context) {
        return formatBytes(databaseSize(context));
    }

    static String formatBytes(long size) {
        if (size <= 0L) return "0 KB";
        if (size < 1024L * 1024L) return (size / 1024L) + " KB";
        return String.format(java.util.Locale.US, "%.1f MB", size / (1024.0 * 1024.0));
    }

    // ── download ──────────────────────────────────────────────────────────

    /** One-shot background-friendly download/update. Returns true on success. */
    static boolean downloadOrUpdate(Context context, String url) {
        return downloadOrUpdate(context, url, null);
    }

    /**
     * Streaming download with progress. Handles both plain CSV and gzip
     * (DB-IP ships {@code .gz}); progress counts the bytes actually pulled
     * off the wire, so a compressed download still shows a real percentage.
     */
    static boolean downloadOrUpdate(Context context, String url, ProgressListener listener) {
        final String targetUrl = url != null && url.trim().length() > 0 ? url.trim() : DEFAULT_URL;
        HttpURLConnection conn = null;
        InputStream in = null;
        OutputStream out = null;
        File tmp = null;
        try {
            File dest = file(context);
            if (dest.getParentFile() != null && !dest.getParentFile().exists()) {
                dest.getParentFile().mkdirs();
            }
            tmp = new File(dest.getParent(), dest.getName() + ".tmp");
            URL remote = new URL(targetUrl);
            conn = (HttpURLConnection) remote.openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(60000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("Accept", "text/csv,application/gzip,*/*");
            int code = conn.getResponseCode();
            if (code != 200) return false;
            long total = -1L;
            try { total = conn.getContentLengthLong(); } catch (Exception ignored) {}
            if (listener != null) listener.onProgress(0L, total);

            CountingInputStream counting =
                new CountingInputStream(new BufferedInputStream(conn.getInputStream()));
            java.io.PushbackInputStream pin = new java.io.PushbackInputStream(counting, 2);
            int b0 = pin.read();
            int b1 = pin.read();
            if (b0 >= 0) pin.unread(b0);
            if (b1 >= 0) pin.unread(b1);
            if (b0 == 0x1f && b1 == 0x8b) {
                in = new GZIPInputStream(pin);
            } else {
                in = pin;
            }
            out = new FileOutputStream(tmp);
            byte[] buffer = new byte[16384];
            int read;
            long lastReport = 0L;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
                long now = System.currentTimeMillis();
                if (listener != null && now - lastReport >= 120) {
                    lastReport = now;
                    listener.onProgress(counting.count, total);
                }
            }
            out.flush();
            out.close();
            out = null;
            in.close();
            in = null;
            if (listener != null) listener.onProgress(
                total > 0 ? total : counting.count, total > 0 ? total : counting.count);

            if (tmp.length() <= 0) return false;
            if (dest.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dest.delete();
            }
            if (!tmp.renameTo(dest)) return false;
            prefs(context).edit()
                .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
                .putString(KEY_VERSION, Long.toString(System.currentTimeMillis()))
                .apply();
            loadedAt = 0L;
            loaded = new Entry[0];
            return true;
        } catch (Exception ignored) {
            return false;
        } finally {
            try { if (out != null) out.close(); } catch (Exception ignored) {}
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            if (conn != null) conn.disconnect();
            if (tmp != null && tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }
    }

    static boolean deleteDatabase(Context context) {
        File f = file(context);
        boolean ok = !f.exists() || f.delete();
        prefs(context).edit().remove(KEY_VERSION).remove(KEY_UPDATED_AT).apply();
        loadedAt = 0L;
        loaded = new Entry[0];
        return ok;
    }

    // ── lookup ────────────────────────────────────────────────────────────

    static IpLookup.Details lookup(Context context, String ip) {
        Entry hit = lookupEntry(context, ip);
        if (hit == null) return null;
        return new IpLookup.Details(
            ip, hit.country, hit.code, hit.region, hit.city,
            hit.isp, hit.asn, hit.lat, hit.lon, IpLookup.Source.OFFLINE
        );
    }

    private static Entry lookupEntry(Context context, String ip) {
        boolean v6 = ip != null && ip.indexOf(':') >= 0;
        BigInteger value = ipToBig(ip);
        if (value == null) return null;
        Entry[] entries = load(context);
        Entry best = null;
        // Lookups are occasional (button tap / one per connect), so a single
        // pass is fine and avoids a second index that would double memory.
        for (Entry entry : entries) {
            if (entry.v6 != v6) continue;
            if (value.and(entry.mask).equals(entry.network)) {
                if (best == null || entry.prefix > best.prefix) best = entry;
            }
        }
        return best;
    }

    private static BigInteger ipToBig(String ip) {
        if (ip == null) return null;
        String s = ip.trim();
        if (s.length() == 0 || s.indexOf(' ') >= 0) return null;
        try {
            byte[] bytes = InetAddress.getByName(s).getAddress();
            if (bytes == null || bytes.length == 0) return null;
            return new BigInteger(1, bytes);
        } catch (Exception e) {
            return null;
        }
    }

    private static Entry[] load(Context context) {
        Entry[] current = loaded;
        long at = loadedAt;
        if (current.length > 0 && at > 0) return current;
        File f = file(context);
        if (!f.isFile() || f.length() <= 0) return current;
        ArrayList<Entry> rows = new ArrayList<>();
        try {
            InputStream raw = new FileInputStream(f);
            InputStream input = raw;
            // Detect gzip by magic bytes (the stored file is always plain,
            // but this also makes a hand-dropped .gz work).
            java.io.PushbackInputStream pin = new java.io.PushbackInputStream(
                new BufferedInputStream(raw), 2);
            int b0 = pin.read();
            int b1 = pin.read();
            if (b0 >= 0) pin.unread(b0);
            if (b1 >= 0) pin.unread(b1);
            input = (b0 == 0x1f && b1 == 0x8b) ? new GZIPInputStream(pin) : pin;
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(input, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Entry entry = parseLine(line);
                    if (entry != null) rows.add(entry);
                }
            }
        } catch (Exception ignored) {
            return current;
        }
        rows.sort(new java.util.Comparator<Entry>() {
            @Override public int compare(Entry a, Entry b) {
                int c = a.v6 == b.v6 ? 0 : (a.v6 ? 1 : -1);
                if (c != 0) return c;
                c = a.network.compareTo(b.network);
                if (c != 0) return c;
                return a.prefix < b.prefix ? -1 : (a.prefix > b.prefix ? 1 : 0);
            }
        });
        Entry[] snapshot = rows.toArray(new Entry[0]);
        loaded = snapshot;
        loadedAt = System.currentTimeMillis();
        return snapshot;
    }

    private static Entry parseLine(String line) {
        if (line == null) return null;
        String s = line.trim();
        if (s.length() == 0 || s.startsWith("#")) return null;
        String[] parts = s.split(",", -1);
        if (parts.length < 3) return null;
        String prefix = parts[0].trim();
        int slash = prefix.indexOf('/');
        if (slash < 0) return null;
        String addr = prefix.substring(0, slash).trim();
        int bits;
        try {
            bits = Integer.parseInt(prefix.substring(slash + 1).trim());
        } catch (Exception ignored) {
            return null;
        }
        boolean v6 = addr.indexOf(':') >= 0;
        int total = v6 ? 128 : 32;
        if (bits < 0 || bits > total) return null;
        BigInteger value = ipToBig(addr);
        if (value == null) return null;
        BigInteger mask = BigInteger.ONE.shiftLeft(total).subtract(BigInteger.ONE)
            .shiftRight(total - bits).shiftLeft(total - bits);
        BigInteger network = value.and(mask);

        String country = parts.length > 1 ? parts[1].trim() : "";
        String code = parts.length > 2 ? parts[2].trim() : "";
        String region = parts.length > 3 ? parts[3].trim() : "";
        String city = parts.length > 4 ? parts[4].trim() : "";
        String isp = parts.length > 5 ? parts[5].trim() : "";
        String asn = parts.length > 6 ? parts[6].trim() : "";
        double lat = Double.NaN;
        double lon = Double.NaN;
        if (parts.length > 7) {
            try { lat = Double.parseDouble(parts[7].trim()); } catch (Exception ignored) {}
        }
        if (parts.length > 8) {
            try { lon = Double.parseDouble(parts[8].trim()); } catch (Exception ignored) {}
        }
        return new Entry(v6, bits, network, mask, country, code, region, city, isp, asn, lat, lon);
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Counts bytes pulled from the network for accurate download progress. */
    private static final class CountingInputStream extends FilterInputStream {
        long count;

        CountingInputStream(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            int r = super.read();
            if (r >= 0) count++;
            return r;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int r = super.read(b, off, len);
            if (r > 0) count += r;
            return r;
        }

        @Override
        public long skip(long n) throws IOException {
            long r = super.skip(n);
            if (r > 0) count += r;
            return r;
        }
    }
}