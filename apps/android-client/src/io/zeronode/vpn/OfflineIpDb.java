package io.zeronode.vpn;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Calendar;
import java.util.Locale;
import java.util.zip.GZIPInputStream;

/**
 * Offline IP geolocation — the Android twin of the desktop DB-IP pipeline.
 *
 * <p>Downloads the free <b>DB-IP Lite City</b> CSV (both the IPv4 and IPv6
 * editions, so one install covers both families), splits it into per-family
 * files and builds a small offset index next to each. Lookups binary-search
 * the index and read only the handful of CSV lines they need, so a 60-90 MB
 * database never has to be loaded into RAM.</p>
 *
 * <p>Three modes: {@code online} (live APIs only), {@code offline} (local DB
 * first, live as fallback), {@code hybrid} (run both and compare).</p>
 *
 * <p>Parseable line formats:</p>
 * <ul>
 *   <li>DB-IP City Lite:
 *       {@code start_ip,end_ip,cc,continent,country_cc,country,sub1_iso,
 *       sub1_name,sub2_iso,sub2_name,city,postal,lat,lon}</li>
 *   <li>Our own CIDR CSV:
 *       {@code prefix,country,code,region,city,isp,asn,lat,lon}</li>
 *   <li>IP2Location-style range:
 *       {@code "1.0.0.0","1.0.0.255","AU","Australia"}</li>
 * </ul>
 */
final class OfflineIpDb {
    static final String MODE_ONLINE = "online";
    static final String MODE_OFFLINE = "offline";
    static final String MODE_HYBRID = "hybrid";
    // Legacy alias.
    private static final String MODE_OFF = "off";

    private static final String PREFS = "offline_ip_db";
    private static final String KEY_MODE = "mode";
    private static final String KEY_ENABLED = "enabled";
    private static final String KEY_VERSION = "version";
    private static final String KEY_UPDATED_AT = "updated_at";

    // DB-IP free monthly datasets (no account). IPv4 + IPv6 city editions.
    private static final String DBIP_CITY_V4 =
        "https://download.db-ip.com/free/dbip-city-lite-%s.csv.gz";
    private static final String DBIP_CITY_V6 =
        "https://download.db-ip.com/free/dbip-city-lite-ipv6-%s.csv.gz";

    /** Legacy / custom single-file source kept for the repo-maintained CSV. */
    static final String DEFAULT_CUSTOM_URL =
        "https://raw.githubusercontent.com/xyzyt010/zeronode-vpn-suite/main/apps/android-client/assets/ipdb/ipv4-country.csv";

    private static final int INDEX_STRIDE = 64;
    private static final int INDEX_HEADER = 20; // magic,ver,family,stride,count

    /** Streamed progress in bytes for the file currently downloading. */
    interface ProgressListener {
        void onProgress(long read, long total);
    }

    private OfflineIpDb() {}

    // ── mode ──────────────────────────────────────────────────────────────

    static String mode(Context context) {
        SharedPreferences p = prefs(context);
        String m = p.getString(KEY_MODE, null);
        if (m == null) {
            m = p.getBoolean(KEY_ENABLED, false) ? MODE_OFFLINE : MODE_ONLINE;
        }
        if (MODE_OFF.equals(m)) m = MODE_ONLINE;
        if (MODE_HYBRID.equals(m)) return MODE_HYBRID;
        if (MODE_OFFLINE.equals(m)) return MODE_OFFLINE;
        return MODE_ONLINE;
    }

    static void setMode(Context context, String mode) {
        String m = MODE_HYBRID.equals(mode) ? MODE_HYBRID
            : MODE_OFFLINE.equals(mode) ? MODE_OFFLINE : MODE_ONLINE;
        prefs(context).edit().putString(KEY_MODE, m)
            .putBoolean(KEY_ENABLED, !MODE_ONLINE.equals(m)).apply();
    }

    static boolean enabled(Context context) {
        return !MODE_ONLINE.equals(mode(context));
    }

    static boolean hybrid(Context context) {
        return MODE_HYBRID.equals(mode(context));
    }

    static String modeLabel(Context context) {
        String m = mode(context);
        if (MODE_HYBRID.equals(m)) return "Hybrid";
        if (MODE_OFFLINE.equals(m)) return "Offline";
        return "Online";
    }

    // ── files ─────────────────────────────────────────────────────────────

    private static File dir(Context context) {
        return new File(context.getFilesDir(), "ipdb");
    }

    private static File csv(Context context, boolean v6) {
        return new File(dir(context), v6 ? "v6.csv" : "v4.csv");
    }

    private static File idxFile(Context context, boolean v6) {
        return new File(dir(context), v6 ? "v6.idx" : "v4.idx");
    }

    static boolean hasDatabase(Context context) {
        File d = dir(context);
        return new File(d, "v4.idx").isFile() || new File(d, "v6.idx").isFile();
    }

    static long databaseSize(Context context) {
        File d = dir(context);
        long total = 0L;
        File[] files = d.listFiles();
        if (files != null) {
            for (File f : files) total += f.length();
        }
        return total;
    }

    static String databaseSizeText(Context context) {
        return formatBytes(databaseSize(context));
    }

    static String formatBytes(long size) {
        if (size <= 0L) return "0 KB";
        if (size < 1024L * 1024L) return (size / 1024L) + " KB";
        return String.format(Locale.US, "%.1f MB", size / (1024.0 * 1024.0));
    }

    static String version(Context context) {
        return prefs(context).getString(KEY_VERSION, "");
    }

    static long updatedAt(Context context) {
        return prefs(context).getLong(KEY_UPDATED_AT, 0L);
    }

    // ── download ──────────────────────────────────────────────────────────

    static boolean downloadOrUpdate(Context context, String url) {
        return downloadOrUpdate(context, url, null);
    }

    /**
     * Download and index. With a blank {@code url}, fetches the DB-IP Lite
     * City IPv4 + IPv6 editions for the current month (falling back one
     * month). With a URL, downloads that single CSV (gzip ok) and splits it.
     */
    static boolean downloadOrUpdate(Context context, String url, ProgressListener listener) {
        try {
            File d = dir(context);
            if (!d.isDirectory() && !d.mkdirs()) return false;
            String custom = url == null ? "" : url.trim();
            boolean ok;
            if (custom.length() > 0) {
                ok = downloadSplit(context, custom, listener);
            } else {
                String month = currentMonth();
                String prev = previousMonth();
                ok = downloadSplit(context, String.format(DBIP_CITY_V4, month), listener);
                if (!ok) ok = downloadSplit(context, String.format(DBIP_CITY_V4, prev), listener);
                if (ok) {
                    boolean ok6 = downloadSplit(context, String.format(DBIP_CITY_V6, month), listener);
                    if (!ok6) downloadSplit(context, String.format(DBIP_CITY_V6, prev), listener);
                }
            }
            if (!ok) return false;
            prefs(context).edit()
                .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
                .putString(KEY_VERSION, currentMonth())
                .apply();
            invalidateCache();
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    /**
     * Stream one source, split lines into v4/v6 CSV files and build their
     * indexes. Returns true when at least one line was written.
     */
    private static boolean downloadSplit(Context context, String url, ProgressListener listener) {
        HttpURLConnection conn = null;
        InputStream in = null;
        BufferedOutputStream v4 = null;
        BufferedOutputStream v6 = null;
        IndexBuilder ib4 = null;
        IndexBuilder ib6 = null;
        File tmp4 = new File(dir(context), "v4.csv.tmp");
        File tmp6 = new File(dir(context), "v6.csv.tmp");
        try {
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(90000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("Accept", "text/csv,application/gzip,*/*");
            if (conn.getResponseCode() != 200) return false;
            long total = -1L;
            try { total = conn.getContentLengthLong(); } catch (Exception ignored) {}

            CountingInputStream counting =
                new CountingInputStream(new BufferedInputStream(conn.getInputStream()));
            java.io.PushbackInputStream pin = new java.io.PushbackInputStream(counting, 2);
            int b0 = pin.read();
            int b1 = pin.read();
            if (b0 >= 0) pin.unread(b0);
            if (b1 >= 0) pin.unread(b1);
            in = (b0 == 0x1f && b1 == 0x8b) ? new GZIPInputStream(pin) : pin;

            v4 = new BufferedOutputStream(new FileOutputStream(tmp4), 1 << 16);
            v6 = new BufferedOutputStream(new FileOutputStream(tmp6), 1 << 16);
            ib4 = new IndexBuilder();
            ib6 = new IndexBuilder();

            BufferedReader reader = new BufferedReader(
                new InputStreamReader(in, StandardCharsets.UTF_8), 1 << 16);
            String line;
            long lastReport = 0L;
            int written = 0;
            while ((line = reader.readLine()) != null) {
                if (line.length() == 0 || line.charAt(0) == '#') continue;
                boolean v6line = line.indexOf(':') >= 0 && looksLikeV6Start(line);
                if (v6line) {
                    byte[] b = (line + "\n").getBytes(StandardCharsets.UTF_8);
                    ib6.record(ib6.bytes, line);
                    v6.write(b);
                    ib6.bytes += b.length;
                } else {
                    byte[] b = (line + "\n").getBytes(StandardCharsets.UTF_8);
                    ib4.record(ib4.bytes, line);
                    v4.write(b);
                    ib4.bytes += b.length;
                }
                written++;
                long now = System.currentTimeMillis();
                if (listener != null && now - lastReport >= 120) {
                    lastReport = now;
                    listener.onProgress(counting.count, total);
                }
            }
            v4.flush();
            v6.flush();
            v4.close(); v4 = null;
            v6.close(); v6 = null;
            reader.close();

            // Promote split files + write indexes, but only for families this
            // source actually contained — otherwise downloading IPv4 alone
            // would wipe an existing IPv6 index (and vice versa).
            if (ib4.entries.size() > 0) {
                promote(tmp4, csv(context, false));
                ib4.write(idxFile(context, false), 4);
            } else {
                tmp4.delete();
            }
            if (ib6.entries.size() > 0) {
                promote(tmp6, csv(context, true));
                ib6.write(idxFile(context, true), 6);
            } else {
                tmp6.delete();
            }
            if (listener != null) listener.onProgress(total > 0 ? total : counting.count,
                total > 0 ? total : counting.count);
            return written > 0;
        } catch (Exception ignored) {
            return false;
        } finally {
            try { if (v4 != null) v4.close(); } catch (Exception ignored) {}
            try { if (v6 != null) v6.close(); } catch (Exception ignored) {}
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            if (conn != null) conn.disconnect();
            if (tmp4.exists()) tmp4.delete();
            if (tmp6.exists()) tmp6.delete();
        }
    }

    private static void promote(File tmp, File dest) throws IOException {
        if (!tmp.exists() || tmp.length() == 0) {
            // Nothing of this family — leave any previous file in place.
            tmp.delete();
            return;
        }
        if (dest.exists()) dest.delete();
        if (!tmp.renameTo(dest)) {
            // rename across failure — copy.
            try (InputStream i = new FileInputStream(tmp);
                 OutputStream o = new FileOutputStream(dest)) {
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = i.read(buf)) > 0) o.write(buf, 0, n);
            }
            tmp.delete();
        }
    }

    static boolean deleteDatabase(Context context) {
        File d = dir(context);
        File[] files = d.listFiles();
        if (files != null) {
            for (File f : files) f.delete();
        }
        prefs(context).edit().remove(KEY_VERSION).remove(KEY_UPDATED_AT).apply();
        invalidateCache();
        return true;
    }

    // ── index building ────────────────────────────────────────────────────

    private static final class IndexBuilder {
        final java.util.ArrayList<long[]> entries = new java.util.ArrayList<>();
        long bytes;
        int lineNo;

        void record(long offset, String line) {
            if (lineNo % INDEX_STRIDE == 0) {
                byte[] start = startIpBytes(line);
                if (start != null) {
                    long hi = 0L, lo = 0L;
                    for (int i = 0; i < 8; i++) hi = (hi << 8) | (start[i] & 0xFF);
                    for (int i = 8; i < 16; i++) lo = (lo << 8) | (start[i] & 0xFF);
                    entries.add(new long[]{hi, lo, offset});
                }
            }
            lineNo++;
        }

        void write(File out, int family) {
            if (out.exists()) out.delete();
            if (entries.isEmpty()) {
                // Still signal presence with an empty index file.
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    writeHeader(fos, family, 0);
                } catch (Exception ignored) {}
                return;
            }
            try (OutputStream os = new BufferedOutputStream(new FileOutputStream(out))) {
                writeHeader(os, family, entries.size());
                for (long[] e : entries) {
                    writeLong(os, e[0]);
                    writeLong(os, e[1]);
                    writeLong(os, e[2]);
                }
                os.flush();
            } catch (Exception ignored) {
            }
        }

        private static void writeHeader(OutputStream os, int family, int count) throws IOException {
            writeInt(os, 0x5A4E4944);
            writeInt(os, 1);
            writeInt(os, family);
            writeInt(os, INDEX_STRIDE);
            writeInt(os, count);
        }
    }

    // ── lookup ────────────────────────────────────────────────────────────

    private static final class Index {
        long[] hi;
        long[] lo;
        long[] offset;
        int count;

        /** Last index entry with start <= (hi,lo), or -1. */
        int floor(long h, long l) {
            int res = -1;
            int a = 0, b = count - 1;
            while (a <= b) {
                int m = (a + b) >>> 1;
                if (cmp(hi[m], lo[m], h, l) <= 0) {
                    res = m;
                    a = m + 1;
                } else {
                    b = m - 1;
                }
            }
            return res;
        }
    }

    private static volatile Index v4Index;
    private static volatile Index v6Index;
    private static volatile long v4IndexAt, v6IndexAt;

    private static void invalidateCache() {
        v4Index = null;
        v6Index = null;
        v4IndexAt = 0L;
        v6IndexAt = 0L;
    }

    private static Index loadIndex(Context context, boolean v6) {
        Index cached = v6 ? v6Index : v4Index;
        long at = v6 ? v6IndexAt : v4IndexAt;
        File f = idxFile(context, v6);
        if (cached != null && at == f.lastModified() && f.isFile()) return cached;
        if (!f.isFile() || f.length() < INDEX_HEADER) return null;
        Index idx = new Index();
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            int magic = raf.readInt();
            raf.readInt(); // version
            raf.readInt(); // family
            raf.readInt(); // stride
            int count = raf.readInt();
            if (magic != 0x5A4E4944 || count < 0) return null;
            long need = INDEX_HEADER + (long) count * 24L;
            if (f.length() < need) count = (int) ((f.length() - INDEX_HEADER) / 24L);
            idx.hi = new long[count];
            idx.lo = new long[count];
            idx.offset = new long[count];
            idx.count = count;
            for (int i = 0; i < count; i++) {
                idx.hi[i] = raf.readLong();
                idx.lo[i] = raf.readLong();
                idx.offset[i] = raf.readLong();
            }
        } catch (Exception e) {
            return null;
        }
        if (v6) {
            v6Index = idx;
            v6IndexAt = f.lastModified();
        } else {
            v4Index = idx;
            v4IndexAt = f.lastModified();
        }
        return idx;
    }

    static IpLookup.Details lookup(Context context, String ip) {
        if (ip == null) return null;
        boolean v6 = ip.indexOf(':') >= 0;
        byte[] target = ipBytes(ip);
        if (target == null) return null;
        Index idx = loadIndex(context, v6);
        if (idx == null) return null;
        long hi = 0L, lo = 0L;
        for (int i = 0; i < 8; i++) hi = (hi << 8) | (target[i] & 0xFF);
        for (int i = 8; i < 16; i++) lo = (lo << 8) | (target[i] & 0xFF);
        int start = idx.floor(hi, lo);
        if (start < 0) start = 0;

        File src = csv(context, v6);
        if (!src.isFile()) return null;
        try (FileInputStream fis = new FileInputStream(src)) {
            long skip = idx.offset[start];
            long skipped = 0L;
            while (skipped < skip) {
                long s = fis.skip(skip - skipped);
                if (s <= 0) break;
                skipped += s;
            }
            BufferedReader reader = new BufferedReader(
                new InputStreamReader(fis, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.length() == 0) continue;
                Parsed p = parseLine(line);
                if (p == null) continue;
                if (p.v6 != v6) continue;
                int c = cmp(p.startHi, p.startLo, hi, lo);
                if (c > 0) break; // past the target
                if (cmp(hi, lo, p.endHi, p.endLo) <= 0) {
                    return new IpLookup.Details(
                        ip, p.country, p.code, p.region, p.city,
                        p.isp, p.asn, p.lat, p.lon, IpLookup.Source.OFFLINE,
                        p.continent, p.area, p.postal, "", "");
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    // ── line parsing ──────────────────────────────────────────────────────

    private static final class Parsed {
        boolean v6;
        long startHi, startLo, endHi, endLo;
        String continent = "";
        String country = "";
        String code = "";
        String region = "";
        String city = "";
        String area = "";
        String postal = "";
        String isp = "";
        String asn = "";
        double lat = Double.NaN;
        double lon = Double.NaN;
    }

    private static Parsed parseLine(String line) {
        String[] parts = splitCsv(line);
        if (parts.length < 3) return null;
        String p0 = unquote(parts[0]);
        Parsed out = new Parsed();
        if (p0.indexOf('/') >= 0) {
            // CIDR form.
            String addr = p0.substring(0, p0.indexOf('/'));
            int bits;
            try { bits = Integer.parseInt(p0.substring(p0.indexOf('/') + 1).trim()); }
            catch (Exception e) { return null; }
            out.v6 = addr.indexOf(':') >= 0;
            int total = out.v6 ? 128 : 32;
            if (bits < 0 || bits > total) return null;
            byte[] net = ipBytes(addr);
            if (net == null) return null;
            int byteOff = out.v6 ? 0 : 12; // IPv4 lives in the low 4 bytes
            byte[] mask = new byte[16];
            for (int i = 0; i < bits; i++) mask[byteOff + i / 8] |= (byte) (0x80 >>> (i % 8));
            byte[] start = new byte[16];
            byte[] end = new byte[16];
            for (int i = 0; i < 16; i++) {
                start[i] = (byte) (net[i] & mask[i]);
                end[i] = (byte) (start[i] | ~mask[i]);
            }
            // Keep the IPv4 zero padding zero on both bounds.
            for (int i = 0; i < byteOff; i++) { start[i] = 0; end[i] = 0; }
            setRange(out, start, end);
            // Our CIDR CSV: country,code,region,city,isp,asn,lat,lon
            out.country = field(parts, 1);
            out.code = field(parts, 2);
            out.region = field(parts, 3);
            out.city = field(parts, 4);
            out.isp = field(parts, 5);
            out.asn = field(parts, 6);
            out.lat = dbl(parts, 7);
            out.lon = dbl(parts, 8);
            return out;
        }
        // Range form.
        String p1 = parts.length > 1 ? unquote(parts[1]) : "";
        out.v6 = p0.indexOf(':') >= 0;
        byte[] start = ipBytes(p0);
        byte[] end = ipBytes(p1);
        if (start == null || end == null) return null;
        setRange(out, start, end);
        if (parts.length >= 12 && isContinent(unquote(parts[2]))) {
            // Extended DB-IP City CSV (14 cols): continent,cc,country,sub1_iso,sub1_name,sub2_iso,sub2_name,city,postal,lat,lon
            out.continent = IpGeoApi.continentName(field(parts, 2));
            out.code = field(parts, 4);
            out.country = field(parts, 5);
            out.region = field(parts, 7);
            out.city = field(parts, 10);
            out.area = IpGeoApi.cleanAreaPart(field(parts, 9), out.city, out.region, out.country);
            out.postal = field(parts, 11);
            out.lat = dbl(parts, 12);
            out.lon = dbl(parts, 13);
        } else if (parts.length >= 8 && isContinent(unquote(parts[2]))) {
            // Free DB-IP City Lite CSV (8 cols): start,end,continent,country_cc,stateprov,city,lat,lon
            out.continent = IpGeoApi.continentName(field(parts, 2));
            out.code = field(parts, 3);
            if (out.code.length() == 2) {
                out.country = new Locale("", out.code).getDisplayCountry(Locale.US);
            }
            out.region = field(parts, 4);
            out.city = field(parts, 5);
            out.lat = dbl(parts, 6);
            out.lon = dbl(parts, 7);
        } else if (parts.length >= 6 && isContinent(unquote(parts[2]))) {
            // Free DB-IP Country Lite CSV (6 cols): start,end,continent,country_cc
            out.continent = IpGeoApi.continentName(field(parts, 2));
            out.code = field(parts, 3);
            if (out.code.length() == 2) {
                out.country = new Locale("", out.code).getDisplayCountry(Locale.US);
            }
        } else {
            // IP2Location-style: start,end,cc,country
            out.code = field(parts, 2);
            out.country = field(parts, 3);
        }
        return out;
    }

    private static void setRange(Parsed out, byte[] start, byte[] end) {
        out.startHi = hi(start);
        out.startLo = lo(start);
        out.endHi = hi(end);
        out.endLo = lo(end);
    }

    // ── helpers ───────────────────────────────────────────────────────────

    private static boolean looksLikeV6Start(String line) {
        String[] parts = splitCsv(line);
        return parts.length > 0 && unquote(parts[0]).indexOf(':') >= 0;
    }

    private static byte[] startIpBytes(String line) {
        String[] parts = splitCsv(line);
        if (parts.length == 0) return null;
        String p0 = unquote(parts[0]);
        int slash = p0.indexOf('/');
        if (slash >= 0) p0 = p0.substring(0, slash);
        return ipBytes(p0);
    }

    private static String[] splitCsv(String line) {
        // DB-IP/IP2Location may quote fields; a simple split is fine because
        // their fields never contain embedded commas except inside quotes
        // (city names occasionally do, but that only shifts later columns).
        java.util.ArrayList<String> out = new java.util.ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') { q = !q; continue; }
            if (c == ',' && !q) {
                out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        out.add(cur.toString());
        return out.toArray(new String[0]);
    }

    private static String unquote(String s) {
        String t = s == null ? "" : s.trim();
        if (t.length() >= 2 && t.charAt(0) == '"' && t.charAt(t.length() - 1) == '"') {
            t = t.substring(1, t.length() - 1);
        }
        return t;
    }

    private static String field(String[] parts, int i) {
        return i >= 0 && i < parts.length ? unquote(parts[i]) : "";
    }

    private static double dbl(String[] parts, int i) {
        try { return Double.parseDouble(field(parts, i)); }
        catch (Exception e) { return Double.NaN; }
    }

    private static boolean isContinent(String s) {
        return "AF".equals(s) || "AN".equals(s) || "AS".equals(s) || "EU".equals(s)
            || "NA".equals(s) || "OC".equals(s) || "SA".equals(s);
    }

    /** IPv4 or IPv6 literal → 16-byte big-endian (IPv4 zero-padded). */
    private static byte[] ipBytes(String ip) {
        if (ip == null) return null;
        String s = ip.trim();
        if (s.length() == 0 || s.indexOf(' ') >= 0) return null;
        try {
            byte[] raw = InetAddress.getByName(s).getAddress();
            if (raw.length == 16) return raw;
            if (raw.length == 4) {
                byte[] out = new byte[16];
                System.arraycopy(raw, 0, out, 12, 4);
                return out;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static long hi(byte[] b) {
        long v = 0L;
        for (int i = 0; i < 8; i++) v = (v << 8) | (b[i] & 0xFF);
        return v;
    }

    private static long lo(byte[] b) {
        long v = 0L;
        for (int i = 8; i < 16; i++) v = (v << 8) | (b[i] & 0xFF);
        return v;
    }

    /** Unsigned 128-bit compare. */
    private static int cmp(long ah, long al, long bh, long bl) {
        int c = Long.compareUnsigned(ah, bh);
        if (c != 0) return c;
        return Long.compareUnsigned(al, bl);
    }

    private static void writeInt(OutputStream os, int v) throws IOException {
        os.write((v >>> 24) & 0xFF);
        os.write((v >>> 16) & 0xFF);
        os.write((v >>> 8) & 0xFF);
        os.write(v & 0xFF);
    }

    private static void writeLong(OutputStream os, long v) throws IOException {
        for (int shift = 56; shift >= 0; shift -= 8) {
            os.write((int) ((v >>> shift) & 0xFF));
        }
    }

    private static String currentMonth() {
        Calendar c = Calendar.getInstance();
        return String.format(Locale.US, "%04d-%02d",
            c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1);
    }

    private static String previousMonth() {
        Calendar c = Calendar.getInstance();
        c.add(Calendar.MONTH, -1);
        return String.format(Locale.US, "%04d-%02d",
            c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1);
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Counts bytes pulled from the network for accurate download progress. */
    private static final class CountingInputStream extends java.io.FilterInputStream {
        long count;

        CountingInputStream(InputStream in) {
            super(in);
        }

        @Override public int read() throws IOException {
            int r = super.read();
            if (r >= 0) count++;
            return r;
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            int r = super.read(b, off, len);
            if (r > 0) count += r;
            return r;
        }

        @Override public long skip(long n) throws IOException {
            long r = super.skip(n);
            if (r > 0) count += r;
            return r;
        }
    }
}