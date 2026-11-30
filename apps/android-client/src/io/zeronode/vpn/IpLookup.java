package io.zeronode.vpn;

import android.content.Context;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * IP address details lookup.
 *
 * <p>Resolves IPv4 and IPv6 addresses via the live GeoIP API chain
 * ({@link IpGeoApi}) and/or the on-device DB-IP Lite City index
 * ({@link OfflineIpDb}), surfacing full network and deep sub-city location
 * details identically across screens.</p>
 */
public final class IpLookup {
    public enum Source {
        API,
        OFFLINE
    }

    /** Both answers for the Hybrid compare view (either may be null). */
    public static final class Result {
        public final Details offline;
        public final Details live;

        public Result(Details offline, Details live) {
            this.offline = offline;
            this.live = live;
        }
    }

    public static final class Details {
        public final String ip;
        public final String continent;
        public final String country;
        public final String countryCode;
        public final String region;
        public final String city;
        public final String area;
        public final String postal;
        public final String timezone;
        public final String isp;
        public final String org;
        public final String asn;
        public final double lat;
        public final double lon;
        public final Source source;

        public Details(
            String ip, String country, String countryCode, String region,
            String city, String isp, String asn, double lat, double lon, Source source
        ) {
            this(ip, country, countryCode, region, city, isp, asn, lat, lon, source,
                "", "", "", "", "");
        }

        public Details(
            String ip, String country, String countryCode, String region,
            String city, String isp, String asn, double lat, double lon, Source source,
            String continent, String area, String postal, String timezone, String org
        ) {
            this.ip = ip == null ? "" : ip;
            this.continent = continent == null ? "" : continent;
            this.country = country == null ? "" : country;
            String cc = countryCode == null ? "" : countryCode.trim();
            if (cc.length() == 2) {
                cc = cc.toUpperCase(Locale.US);
            }
            this.countryCode = cc;
            this.region = region == null ? "" : region;
            this.city = city == null ? "" : city;
            this.area = area == null ? "" : area;
            this.postal = postal == null ? "" : postal;
            this.timezone = timezone == null ? "" : timezone;
            this.isp = isp == null ? "" : isp;
            this.org = org == null ? "" : org;
            this.asn = asn == null ? "" : asn;
            this.lat = lat;
            this.lon = lon;
            this.source = source == null ? Source.API : source;
        }
    }

    public interface Route {
        String fetch(String url) throws Exception;
    }

    private IpLookup() {
    }

    private static final FreeIpApi sharedApi = new FreeIpApi(
        new FreeIpApi.Fetcher() {
            @Override
            public String fetch(String url) throws Exception {
                throw new java.io.IOException("no direct transport");
            }
        },
        new FreeIpApi.Clock() {
            @Override
            public long now() {
                return System.currentTimeMillis();
            }
        }
    );

    /**
     * Look up details for one address.
     *
     * @param ctx   application context (checks offline DB mode)
     * @param ip    IPv4 or IPv6 literal
     * @param route transport used to reach the API
     * @return the resolved details, or {@code null} when no endpoint answered
     */
    public static Details lookupIpDetails(Context ctx, String ip, Route route) {
        String clean = FreeIpApi.normalizeIpLiteral(ip);
        if (clean.length() == 0 || route == null || !looksLikeIp(clean)) {
            return null;
        }
        Details offline = null;
        if (ctx != null && OfflineIpDb.enabled(ctx)) {
            offline = OfflineIpDb.lookup(ctx, clean);
            if (offline != null && !OfflineIpDb.hybrid(ctx)) {
                return offline;
            }
        }
        Details live = lookupLive(clean, route);
        return live != null ? live : offline;
    }

    /** Local database only — never touches the network. */
    public static Details lookupOffline(Context ctx, String ip) {
        if (ctx == null || !OfflineIpDb.hasDatabase(ctx)) return null;
        String clean = FreeIpApi.normalizeIpLiteral(ip);
        if (clean.length() == 0 || !looksLikeIp(clean)) return null;
        return OfflineIpDb.lookup(ctx, clean);
    }

    /** Live API only — the same services the desktop clients use, plus area enrichment. */
    public static Details lookupLive(String ip, Route route) {
        String clean = FreeIpApi.normalizeIpLiteral(ip);
        if (clean.length() == 0 || route == null || !looksLikeIp(clean)) {
            return null;
        }
        String block = IpGeoApi.lookup(clean, route);
        if (block != null && block.startsWith("OK")) {
            Details hit = detailsFromKvBlock(block, clean, Source.API);
            if (hit != null) {
                return hit;
            }
        }
        final Route transport = route;
        FreeIpApi.Fetcher fetcher = new FreeIpApi.Fetcher() {
            @Override
            public String fetch(String url) throws Exception {
                return transport.fetch(url);
            }
        };
        try {
            block = sharedApi.lookup(clean, "seam", fetcher);
        } catch (Exception e) {
            return null;
        }
        if (block == null || !block.startsWith("OK")) {
            return null;
        }
        Details hit = detailsFromKvBlock(block, clean, Source.API);
        if (hit != null && hit.area.length() == 0 && !Double.isNaN(hit.lat) && !Double.isNaN(hit.lon)) {
            String enriched = IpGeoApi.enrichBlockArea(block, route);
            Details better = detailsFromKvBlock(enriched, clean, Source.API);
            if (better != null) return better;
        }
        return hit;
    }

    /** Run the local DB and the live APIs together for the compare view. */
    public static Result lookupCompare(Context ctx, String ip, Route route) {
        Details offline = lookupOffline(ctx, ip);
        Details live = lookupLive(ip, route);
        return new Result(offline, live);
    }

    static Details detailsFromKvBlock(String block, String fallbackIp, Source source) {
        if (block == null) {
            return null;
        }
        Map<String, String> kv = parseKv(block);
        String status = kv.get("status");
        if (status != null && status.length() > 0 && !status.equals("OK")) {
            return null;
        }
        String outIp = kv.get("ip");
        if (outIp == null || outIp.length() == 0) {
            outIp = fallbackIp == null ? "" : fallbackIp;
        }
        if (outIp.length() == 0) {
            return null;
        }
        String continent = nz(kv.get("continent"));
        String country = nz(kv.get("country"));
        String countryCode = nz(kv.get("country_code"));
        if (countryCode.length() == 2) {
            countryCode = countryCode.toUpperCase(Locale.US);
        }
        String region = nz(kv.get("region"));
        if (region.length() == 0) {
            region = nz(kv.get("region_name"));
        }
        String city = nz(kv.get("city"));
        String area = nz(kv.get("area"));
        if (area.length() == 0) area = nz(kv.get("district"));
        if (area.length() == 0) area = nz(kv.get("locality"));
        String postal = nz(kv.get("postal"));
        if (postal.length() == 0) postal = nz(kv.get("zip"));
        String timezone = nz(kv.get("timezone"));
        String isp = nz(kv.get("isp"));
        String org = nz(kv.get("org"));
        String asn = nz(kv.get("asn"));
        double lat = parseDouble(kv.get("lat"));
        double lon = parseDouble(kv.get("lon"));
        Source src = source == null ? Source.API : source;
        return new Details(outIp, country, countryCode, region, city, isp, asn, lat, lon, src,
            continent, area, postal, timezone, org);
    }

    private static Map<String, String> parseKv(String block) {
        Map<String, String> values = new HashMap<String, String>();
        if (block == null || block.length() == 0) {
            return values;
        }
        String[] lines = block.split("\n");
        if (lines.length > 0) {
            values.put("status", lines[0]);
        }
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int eq = line.indexOf('=');
            if (eq > 0) {
                values.put(line.substring(0, eq), line.substring(eq + 1));
            }
        }
        return values;
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }

    private static double parseDouble(String value) {
        if (value == null || value.length() == 0) {
            return Double.NaN;
        }
        try {
            return Double.parseDouble(value.trim());
        } catch (Exception e) {
            return Double.NaN;
        }
    }

    private static boolean looksLikeIp(String ip) {
        if (ip == null || ip.length() < 3) {
            return false;
        }
        if (ip.indexOf('<') >= 0 || ip.indexOf(' ') >= 0) {
            return false;
        }
        return ip.indexOf('.') > 0 || ip.indexOf(':') > 0;
    }
}
