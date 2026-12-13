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
 * <p>Downloads the free <b>DB-IP Lite City</b> CSV — a single monthly file
 * containing BOTH IPv4 and IPv6 ranges (verified: ~84 MB gz, ~666 MB
 * decompressed) — splits it into per-family files and builds a small offset
 * index next to each. Lookups binary-search the index and read only the
 * handful of CSV lines they need, so the database never loads into RAM.
 * The update also fetches the small intel feeds (Tor bulk exit list +
 * IPsum) used for the offline reputation verdict.</p>
 *
 * <p>Three modes: {@code online} (live APIs only), {@code offline} (local DB
 * first, live as fallback), {@code hybrid} (run both and compare).</p>
 *
 * <p>Parseable line formats:</p>
 * <ul>
 *   <li>DB-IP City Lite (8 cols):
 *       {@code start_ip,end_ip,continent,country_cc,stateprov,city,lat,lon}</li>
 *   <li>DB-IP Location paid (15 cols):
 *       {@code start,end,continent,country_cc,stateprov_code,stateprov,
 *       district,city,zipcode,lat,lon,geoname_id,tz_offset,tz_name,weather}</li>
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

    // DB-IP free monthly City Lite dataset (no account). ONE file holds both
    // families (IPv4 section followed by IPv6 section); there is no separate
    // IPv6 edition URL — the old dbip-city-lite-ipv6-* URL 404s.
    private static final String DBIP_CITY =
        "https://download.db-ip.com/free/dbip-city-lite-%s.csv.gz";

    // Small offline intel feeds downloaded alongside the geo DB.
    private static final String TOR_BULK_URL =
        "https://check.torproject.org/torbulkexitlist";
    private static final String IPSUM_URL =
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt";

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
            .putBoolean(KEY_ENABLED, !MODE_ONLINE.equals(m)).commit();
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

    private static File torExitFile(Context context) {
        return new File(dir(context), "tor-exits.txt");
    }

    private static File ipsumFile(Context context) {
        return new File(dir(context), "ipsum.txt");
    }

    static boolean hasTorExitList(Context context) {
        File f = torExitFile(context);
        return f.isFile() && f.length() > 0;
    }

    static boolean hasIpsumList(Context context) {
        File f = ipsumFile(context);
        return f.isFile() && f.length() > 0;
    }

    private static volatile java.util.Set<String> torExitCache;
    private static volatile long torExitCacheAt;
    private static volatile long torExitCacheLen;
    private static volatile java.util.Map<String, Integer> ipsumCache;
    private static volatile long ipsumCacheAt;
    private static volatile long ipsumCacheLen;

    static boolean isTorExit(Context context, String ip) {
        if (ip == null) return false;
        String probe = ip.trim().toLowerCase(Locale.US);
        if (probe.startsWith("::ffff:")) probe = probe.substring(7);
        java.util.Set<String> set = torExitSet(context);
        return set != null && set.contains(probe);
    }

    private static synchronized java.util.Set<String> torExitSet(Context context) {
        File f = torExitFile(context);
        if (!f.isFile()) return null;
        long at = f.lastModified();
        long len = f.length();
        if (torExitCache != null && torExitCacheAt == at && torExitCacheLen == len) {
            return torExitCache;
        }
        java.util.Set<String> set = new java.util.HashSet<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                String s = line.trim().toLowerCase(Locale.US);
                if (s.startsWith("exitnode ")) s = s.substring(9).trim();
                if (s.length() > 0 && s.charAt(0) != '#') set.add(s);
            }
        } catch (Exception ignored) {
            return torExitCache;
        }
        torExitCache = set;
        torExitCacheAt = at;
        torExitCacheLen = len;
        return set;
    }

    static int ipsumScore(Context context, String ip) {
        if (ip == null) return 0;
        java.util.Map<String, Integer> map = ipsumScores(context);
        if (map == null) return 0;
        Integer v = map.get(ip.trim().toLowerCase(Locale.US));
        return v == null ? 0 : v.intValue();
    }

    private static synchronized java.util.Map<String, Integer> ipsumScores(Context context) {
        File f = ipsumFile(context);
        if (!f.isFile()) return null;
        long at = f.lastModified();
        long len = f.length();
        if (ipsumCache != null && ipsumCacheAt == at && ipsumCacheLen == len) {
            return ipsumCache;
        }
        java.util.Map<String, Integer> map = new java.util.HashMap<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                String t = line.trim();
                if (t.length() == 0 || t.startsWith("#")) continue;
                int tab = t.indexOf('\t');
                if (tab < 0) tab = t.indexOf(' ');
                if (tab <= 0) continue;
                String addr = t.substring(0, tab).trim().toLowerCase(Locale.US);
                int score = 0;
                try {
                    score = Integer.parseInt(t.substring(tab + 1).trim().split("\\s+")[0]);
                } catch (Exception ignored) {
                }
                if (addr.length() > 0) map.put(addr, Integer.valueOf(score));
            }
        } catch (Exception ignored) {
            return ipsumCache;
        }
        ipsumCache = map;
        ipsumCacheAt = at;
        ipsumCacheLen = len;
        return map;
    }

    private static void invalidateIntelCaches() {
        torExitCache = null;
        torExitCacheAt = 0L;
        torExitCacheLen = 0L;
        ipsumCache = null;
        ipsumCacheAt = 0L;
        ipsumCacheLen = 0L;
    }

    static boolean hasDatabase(Context context) {
        return familyInstalled(context, false) || familyInstalled(context, true);
    }

    /** Installed = CSV present AND a valid, complete index header for it. */
    private static boolean familyInstalled(Context context, boolean v6) {
        File csvFile = csv(context, v6);
        File idx = idxFile(context, v6);
        if (!csvFile.isFile() || csvFile.length() == 0) return false;
        if (!idx.isFile() || idx.length() < INDEX_HEADER) return false;
        try (RandomAccessFile raf = new RandomAccessFile(idx, "r")) {
            if (raf.readInt() != 0x5A4E4944) return false;
            if (raf.readInt() != 1) return false;
            if (raf.readInt() != (v6 ? 6 : 4)) return false;
            if (raf.readInt() != INDEX_STRIDE) return false;
            int count = raf.readInt();
            if (count <= 0) return false;
            return idx.length() >= INDEX_HEADER + (long) count * 24L;
        } catch (Exception e) {
            return false;
        }
    }

    static long databaseSize(Context context) {
        File d = dir(context);
        long total = 0L;
        File[] files = d.listFiles();
        if (files != null) {
            for (File f : files) {
                if (!f.getName().endsWith(".tmp")) total += f.length();
            }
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
     * Download and index. With a blank {@code url}, fetches the single DB-IP
     * Lite City file for the current UTC month (falling back one month) —
     * that one file contains both IPv4 and IPv6 ranges. With a URL, downloads
     * that single CSV (gzip ok) and splits it. On success also refreshes the
     * small intel feeds (Tor exits + IPsum) used by the offline verdict.
     */
    static boolean downloadOrUpdate(Context context, String url, ProgressListener listener) {
        try {
            File d = dir(context);
            if (!d.isDirectory() && !d.mkdirs()) return false;
            String custom = url == null ? "" : url.trim();
            boolean ok;
            String usedVersion;
            if (custom.length() > 0) {
                ok = downloadSplit(context, custom, listener);
                usedVersion = "custom";
            } else {
                String month = currentMonth();
                String prev = previousMonth();
                usedVersion = month;
                ok = downloadSplit(context, String.format(DBIP_CITY, month), listener);
                if (!ok) {
                    ok = downloadSplit(context, String.format(DBIP_CITY, prev), listener);
                    usedVersion = prev;
                }
            }
            if (!ok) return false;
            downloadIntelFeeds(context);
            prefs(context).edit()
                .putLong(KEY_UPDATED_AT, System.currentTimeMillis())
                .putString(KEY_VERSION, usedVersion)
                .commit();
            invalidateCache();
            invalidateIntelCaches();
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    /** Best-effort refresh of the small offline intel feeds (never fails the DB update). */
    private static void downloadIntelFeeds(Context context) {
        downloadTextToFile(context, TOR_BULK_URL,
            new File(dir(context), "tor-exits.txt"));
        downloadTextToFile(context, IPSUM_URL,
            new File(dir(context), "ipsum.txt"));
    }

    private static void downloadTextToFile(Context context, String url, File dest) {
        HttpURLConnection conn = null;
        InputStream in = null;
        File tmp = new File(dir(context), dest.getName() + ".tmp");
        try {
            conn = (HttpURLConnection) new URL(url).openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(60000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("Accept", "text/plain,*/*");
            if (conn.getResponseCode() != 200) return;
            in = new BufferedInputStream(conn.getInputStream());
            try (OutputStream out = new BufferedOutputStream(new FileOutputStream(tmp))) {
                byte[] buf = new byte[1 << 15];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                out.flush();
            }
            if (tmp.length() > 0) promote(tmp, dest);
        } catch (Exception ignored) {
            tmp.delete();
        } finally {
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            if (conn != null) conn.disconnect();
            if (tmp.exists()) tmp.delete();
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
        File tmpIdx4 = new File(dir(context), "v4.idx.tmp");
        File tmpIdx6 = new File(dir(context), "v6.idx.tmp");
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

            // Promote split files + indexes, but only for families this
            // source actually contained AND whose index wrote completely —
            // otherwise downloading IPv4 alone would wipe an existing IPv6
            // index (and vice versa), or leave new CSV under a stale index.
            // Success means at least one family was really indexed.
            boolean ok4 = ib4.entries.size() > 0
                && ib4.write(tmpIdx4, 4)
                && familyInstalledTmp(tmpIdx4, tmp4, 4);
            boolean ok6 = ib6.entries.size() > 0
                && ib6.write(tmpIdx6, 6)
                && familyInstalledTmp(tmpIdx6, tmp6, 6);
            if (ok4) {
                promote(tmp4, csv(context, false));
                promote(tmpIdx4, idxFile(context, false));
            }
            if (ok6) {
                promote(tmp6, csv(context, true));
                promote(tmpIdx6, idxFile(context, true));
            }
            if (listener != null) listener.onProgress(total > 0 ? total : counting.count,
                total > 0 ? total : counting.count);
            return ok4 || ok6;
        } catch (Exception ignored) {
            return false;
        } finally {
            try { if (v4 != null) v4.close(); } catch (Exception ignored) {}
            try { if (v6 != null) v6.close(); } catch (Exception ignored) {}
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            if (conn != null) conn.disconnect();
            if (tmp4.exists()) tmp4.delete();
            if (tmp6.exists()) tmp6.delete();
            if (tmpIdx4.exists()) tmpIdx4.delete();
            if (tmpIdx6.exists()) tmpIdx6.delete();
        }
    }

    /** Header completeness check for a just-written tmp index + its CSV. */
    private static boolean familyInstalledTmp(File idx, File csvFile, int family) {
        if (idx == null || csvFile == null) return false;
        if (!idx.isFile() || idx.length() < INDEX_HEADER) return false;
        if (!csvFile.isFile() || csvFile.length() == 0) return false;
        try (RandomAccessFile raf = new RandomAccessFile(idx, "r")) {
            if (raf.readInt() != 0x5A4E4944) return false;
            if (raf.readInt() != 1) return false;
            if (raf.readInt() != family) return false;
            if (raf.readInt() != INDEX_STRIDE) return false;
            int count = raf.readInt();
            return count > 0 && idx.length() >= INDEX_HEADER + (long) count * 24L;
        } catch (Exception e) {
            return false;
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
        boolean ok = true;
        File[] files = d.listFiles();
        if (files != null) {
            for (File f : files) {
                if (!f.delete() && f.exists()) ok = false;
            }
        }
        if (ok) {
            prefs(context).edit().remove(KEY_VERSION).remove(KEY_UPDATED_AT).commit();
        }
        invalidateCache();
        invalidateIntelCaches();
        return ok;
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

        boolean write(File out, int family) {
            if (out.exists()) out.delete();
            if (entries.isEmpty()) {
                // Still signal presence with an empty index file.
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    writeHeader(fos, family, 0);
                    return true;
                } catch (Exception ignored) {
                    return false;
                }
            }
            try (OutputStream os = new BufferedOutputStream(new FileOutputStream(out))) {
                writeHeader(os, family, entries.size());
                for (long[] e : entries) {
                    writeLong(os, e[0]);
                    writeLong(os, e[1]);
                    writeLong(os, e[2]);
                }
                os.flush();
                return true;
            } catch (Exception ignored) {
                return false;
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
    private static volatile long v4IndexLen, v6IndexLen;

    private static void invalidateCache() {
        v4Index = null;
        v6Index = null;
        v4IndexAt = 0L;
        v6IndexAt = 0L;
        v4IndexLen = 0L;
        v6IndexLen = 0L;
    }

    private static Index loadIndex(Context context, boolean v6) {
        Index cached = v6 ? v6Index : v4Index;
        long at = v6 ? v6IndexAt : v4IndexAt;
        long len = v6 ? v6IndexLen : v4IndexLen;
        File f = idxFile(context, v6);
        if (cached != null && at == f.lastModified() && len == f.length() && f.isFile()) return cached;
        if (!f.isFile() || f.length() < INDEX_HEADER) return null;
        Index idx = new Index();
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            int magic = raf.readInt();
            int version = raf.readInt();
            int family = raf.readInt();
            int stride = raf.readInt();
            int count = raf.readInt();
            if (magic != 0x5A4E4944 || count < 0) return null;
            if (version != 1 || stride != INDEX_STRIDE || family != (v6 ? 6 : 4)) return null;
            long need = INDEX_HEADER + (long) count * 24L;
            if (f.length() < need) return null;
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
            v6IndexLen = f.length();
        } else {
            v4Index = idx;
            v4IndexAt = f.lastModified();
            v4IndexLen = f.length();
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
                        p.continent, p.area, p.postal, p.timezone, "");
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
        String timezone = "";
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
            if ("ZZ".equalsIgnoreCase(out.code) || "ZZ".equalsIgnoreCase(out.country)) return null;
            return out;
        }
        // Range form.
        String p1 = parts.length > 1 ? unquote(parts[1]) : "";
        out.v6 = p0.indexOf(':') >= 0;
        byte[] start = ipBytes(p0);
        byte[] end = ipBytes(p1);
        if (start == null || end == null) return null;
        setRange(out, start, end);
        if (parts.length >= 15 && isContinent(unquote(parts[2]))) {
            // DB-IP Location (paid) 15 cols: start,end,continent,country_cc,
            // stateprov_code,stateprov,district,city,zipcode,lat,lon,
            // geoname_id,tz_offset,tz_name,weather_code
            out.continent = IpGeoApi.continentName(field(parts, 2));
            out.code = field(parts, 3);
            if (out.code.length() == 2) {
                out.country = new Locale("", out.code).getDisplayCountry(Locale.US);
            }
            out.region = field(parts, 5);
            out.area = IpGeoApi.cleanAreaPart(field(parts, 6), field(parts, 7), out.region, out.country);
            out.city = field(parts, 7);
            out.postal = field(parts, 8);
            out.lat = dbl(parts, 9);
            out.lon = dbl(parts, 10);
            out.timezone = field(parts, 13);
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
        } else if (parts.length == 3) {
            // DB-IP Country Lite (3 cols): start,end,country (code or name)
            String c = field(parts, 2);
            if (c.length() == 2) {
                out.code = c;
                out.country = new Locale("", c).getDisplayCountry(Locale.US);
            } else {
                out.country = c;
            }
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
        // ZZ = DB-IP placeholder for unallocated/reserved space: not a real hit.
        if ("ZZ".equalsIgnoreCase(out.code) || "ZZ".equalsIgnoreCase(out.country)) return null;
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

    /**
     * Strict numeric IP literal → 16-byte big-endian (IPv4 zero-padded).
     * Never resolves hostnames (the previous InetAddress.getByName parser
     * could trigger DNS lookups on garbage/hostname input).
     */
    private static byte[] ipBytes(String ip) {
        if (ip == null) return null;
        String s = ip.trim();
        if (s.length() == 0 || s.indexOf(' ') >= 0) return null;
        if (s.indexOf(':') >= 0) {
            String expanded = IpGeoApi.expandIpv6(s);
            if (expanded == null) return null;
            String[] groups = expanded.split(":", -1);
            if (groups.length != 8) return null;
            byte[] out = new byte[16];
            for (int i = 0; i < 8; i++) {
                int v;
                try {
                    v = Integer.parseInt(groups[i], 16);
                } catch (Exception e) {
                    return null;
                }
                out[i * 2] = (byte) ((v >>> 8) & 0xFF);
                out[i * 2 + 1] = (byte) (v & 0xFF);
            }
            return out;
        }
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return null;
        byte[] out = new byte[16];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.length() == 0 || p.length() > 3) return null;
            for (int j = 0; j < p.length(); j++) {
                if (!Character.isDigit(p.charAt(j))) return null;
            }
            int v;
            try {
                v = Integer.parseInt(p);
            } catch (Exception e) {
                return null;
            }
            if (v < 0 || v > 255) return null;
            out[12 + i] = (byte) v;
        }
        return out;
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
        Calendar c = Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC"));
        return String.format(Locale.US, "%04d-%02d",
            c.get(Calendar.YEAR), c.get(Calendar.MONTH) + 1);
    }

    private static String previousMonth() {
        Calendar c = Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC"));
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