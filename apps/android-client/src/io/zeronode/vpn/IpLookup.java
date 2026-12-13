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
        // ── Intel (reputation) layer, populated by IpIntel ──────────────
        public final String hostname;
        public final String verdictLevel;
        public final String verdictTitle;
        public final String verdictSubtitle;
        public final int risk;
        public final boolean flagAbuser;
        public final boolean flagTor;
        public final boolean flagVpn;
        public final boolean flagProxy;
        public final boolean flagDatacenter;
        public final boolean flagMobile;
        public final String sourcesText;
        public final String signalsText;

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
            this.hostname = "";
            this.verdictLevel = "";
            this.verdictTitle = "";
            this.verdictSubtitle = "";
            this.risk = 0;
            this.flagAbuser = false;
            this.flagTor = false;
            this.flagVpn = false;
            this.flagProxy = false;
            this.flagDatacenter = false;
            this.flagMobile = false;
            this.sourcesText = "";
            this.signalsText = "";
        }

        public Details(
            String ip, String country, String countryCode, String region,
            String city, String isp, String asn, double lat, double lon, Source source,
            String continent, String area, String postal, String timezone, String org,
            String hostname, String verdictLevel, String verdictTitle,
            String verdictSubtitle, int risk,
            boolean flagAbuser, boolean flagTor, boolean flagVpn, boolean flagProxy,
            boolean flagDatacenter, boolean flagMobile,
            String sourcesText, String signalsText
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
            this.hostname = hostname == null ? "" : hostname;
            this.verdictLevel = verdictLevel == null ? "" : verdictLevel;
            this.verdictTitle = verdictTitle == null ? "" : verdictTitle;
            this.verdictSubtitle = verdictSubtitle == null ? "" : verdictSubtitle;
            this.risk = risk;
            this.flagAbuser = flagAbuser;
            this.flagTor = flagTor;
            this.flagVpn = flagVpn;
            this.flagProxy = flagProxy;
            this.flagDatacenter = flagDatacenter;
            this.flagMobile = flagMobile;
            this.sourcesText = sourcesText == null ? "" : sourcesText;
            this.signalsText = signalsText == null ? "" : signalsText;
        }

        /** Copy with the intel verdict attached (geo fields unchanged). */
        public Details withIntel(IpIntel.Intel intel) {
            if (intel == null) return this;
            return new Details(ip, country, countryCode, region, city, isp, asn,
                lat, lon, source, continent, area, postal, timezone, org,
                hostname.length() > 0 ? hostname : intel.hostname,
                intel.level, intel.title, intel.subtitle, intel.risk,
                intel.abuser, intel.tor, intel.vpn, intel.proxy,
                intel.datacenter, intel.mobile,
                intel.sourcesText, intel.signalsText);
        }

        /** Copy with a merged provider attribution string. */
        public Details withSourcesText(String sources) {
            if (sources == null || sources.length() == 0) return this;
            return new Details(ip, country, countryCode, region, city, isp, asn,
                lat, lon, source, continent, area, postal, timezone, org,
                hostname, verdictLevel, verdictTitle, verdictSubtitle, risk,
                flagAbuser, flagTor, flagVpn, flagProxy, flagDatacenter, flagMobile,
                sources, signalsText);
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
                return offline.withIntel(IpIntel.offlineIntel(ctx, offline));
            }
        }
        Details live = lookupLive(clean, route);
        if (live != null) return live;
        return offline != null && ctx != null
            ? offline.withIntel(IpIntel.offlineIntel(ctx, offline)) : offline;
    }

    /** Local database only — never touches the network (intel feeds are on-device files). */
    public static Details lookupOffline(Context ctx, String ip) {
        if (ctx == null || !OfflineIpDb.hasDatabase(ctx)) return null;
        String clean = FreeIpApi.normalizeIpLiteral(ip);
        if (clean.length() == 0 || !looksLikeIp(clean)) return null;
        Details offline = OfflineIpDb.lookup(ctx, clean);
        return offline != null ? offline.withIntel(IpIntel.offlineIntel(ctx, offline)) : null;
    }

    /**
     * Live lookup: merged multi-provider geo (IpGeoApi) + FreeIPAPI candidate
     * merged field-by-field, then the full IpIntel reputation fan-out.
     */
    public static Details lookupLive(String ip, Route route) {
        String clean = FreeIpApi.normalizeIpLiteral(ip);
        if (clean.length() == 0 || route == null || !looksLikeIp(clean)) {
            return null;
        }
        Details hit = null;
        String block = IpGeoApi.lookupMerged(clean, route);
        if (block != null && block.startsWith("OK")) {
            hit = detailsFromKvBlock(block, clean, Source.API);
        }
        final Route transport = route;
        FreeIpApi.Fetcher fetcher = new FreeIpApi.Fetcher() {
            @Override
            public String fetch(String url) throws Exception {
                return transport.fetch(url);
            }
        };
        String freeBlock = null;
        try {
            freeBlock = sharedApi.lookup(clean, "seam", fetcher);
        } catch (Exception ignored) {
            freeBlock = null;
        }
        if (freeBlock != null && freeBlock.startsWith("OK")) {
            Details free = detailsFromKvBlock(freeBlock, clean, Source.API);
            if (free != null) {
                hit = hit == null ? free : mergeDetails(hit, free.withSourcesText("FreeIPAPI"));
            }
        }
        if (hit == null) return null;
        if (hit.area.length() == 0 && hasCoords(hit) && freeBlock != null) {
            String enriched = IpGeoApi.enrichBlockArea(freeBlock, route);
            Details better = detailsFromKvBlock(enriched, clean, Source.API);
            if (better != null) hit = mergeDetails(hit, better);
        }
        return hit.withIntel(IpIntel.fetchIntel(clean, route, hit));
    }

    private static boolean hasCoords(Details d) {
        return d != null && !Double.isNaN(d.lat) && !Double.isNaN(d.lon)
            && !(d.lat == 0.0 && d.lon == 0.0);
    }

    /** Field-by-field merge: primary wins, secondary fills gaps. */
    static Details mergeDetails(Details primary, Details secondary) {
        if (primary == null) return secondary;
        if (secondary == null) return primary;
        boolean useSecondaryCoords = !hasCoords(primary) && hasCoords(secondary);
        Details merged = new Details(
            firstNonEmpty(primary.ip, secondary.ip),
            firstNonEmpty(primary.country, secondary.country),
            firstNonEmpty(primary.countryCode, secondary.countryCode),
            firstNonEmpty(primary.region, secondary.region),
            firstNonEmpty(primary.city, secondary.city),
            firstNonEmpty(primary.isp, secondary.isp),
            firstNonEmpty(primary.asn, secondary.asn),
            useSecondaryCoords ? secondary.lat : primary.lat,
            useSecondaryCoords ? secondary.lon : primary.lon,
            Source.API,
            firstNonEmpty(primary.continent, secondary.continent),
            firstNonEmpty(primary.area, secondary.area),
            firstNonEmpty(primary.postal, secondary.postal),
            firstNonEmpty(primary.timezone, secondary.timezone),
            firstNonEmpty(primary.org, secondary.org));
        String sources = primary.sourcesText;
        String other = secondary.sourcesText;
        if (other.length() > 0) {
            sources = sources.length() > 0 && !sources.contains(other)
                ? sources + " + " + other : (sources.length() > 0 ? sources : other);
        }
        return merged.withSourcesText(sources);
    }

    private static String firstNonEmpty(String a, String b) {
        return a != null && a.length() > 0 ? a : (b == null ? "" : b);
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
        Details details = new Details(outIp, country, countryCode, region, city, isp, asn, lat, lon, src,
            continent, area, postal, timezone, org);
        String provider = nz(kv.get("provider"));
        return provider.length() > 0 ? details.withSourcesText(provider) : details;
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
        if (ip == null || ip.length() < 2) {
            return false;
        }
        if (ip.indexOf('<') >= 0 || ip.indexOf(' ') >= 0) {
            return false;
        }
        if (ip.startsWith("::")) return ip.indexOf(':') >= 0;
        return ip.indexOf('.') > 0 || ip.indexOf(':') > 0;
    }
}
