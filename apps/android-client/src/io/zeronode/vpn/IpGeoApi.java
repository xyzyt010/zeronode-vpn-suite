package io.zeronode.vpn;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Online GeoIP lookup for one specific IP address.
 *
 * <p>Endpoint parity with the desktop clients — the same three services the
 * Linux and Windows builds use ({@code ipwho.is}, {@code ip-api.com},
 * {@code ipapi.co}), plus optional reverse-geocoding of coordinates to resolve
 * deeper sub-city area/district details when the GeoIP provider omits them.</p>
 */
final class IpGeoApi {

    /** Cache window — geo answers change slowly, and free tiers rate-limit. */
    private static final long CACHE_MS = 5 * 60 * 1000L;
    private static final long AREA_CACHE_MS = 30 * 60 * 1000L;

    private static final Map<String, String> CACHE = new HashMap<>();
    private static final Map<String, Long> CACHE_AT = new HashMap<>();
    private static final Map<String, String[]> AREA_CACHE = new HashMap<>();
    private static final Map<String, Long> AREA_CACHE_AT = new HashMap<>();

    private IpGeoApi() {
    }

    /** Reverse-geolocate {@code rawIp} including sub-city area enrichment. */
    static String lookup(String rawIp, IpLookup.Route route) {
        return lookupInternal(rawIp, route, true);
    }

    /** Reverse-geolocate {@code rawIp} without extra coordinate reverse-geocode calls. */
    static String lookupBasic(String rawIp, IpLookup.Route route) {
        return lookupInternal(rawIp, route, false);
    }

    /**
     * Merge ALL live geo providers field-by-field (first non-empty wins, in
     * provider-priority order) instead of stopping at the first answer. The
     * merged block carries a {@code provider=} attribution line.
     */
    static String lookupMerged(String rawIp, IpLookup.Route route) {
        return lookupMergedInternal(rawIp, route);
    }

    private static synchronized String lookupMergedInternal(
        String rawIp, IpLookup.Route route
    ) {
        String ip = FreeIpApi.normalizeIpLiteral(rawIp);
        if (ip.length() == 0 || route == null || !looksLikeIp(ip)) {
            return null;
        }
        String key = ip.toLowerCase(Locale.US);
        Long at = CACHE_AT.get(key);
        if (at != null && System.currentTimeMillis() - at.longValue() <= CACHE_MS) {
            String hit = CACHE.get(key);
            if (hit != null) {
                if (kvGet(hit, "area").length() == 0) {
                    String enriched = enrichBlockArea(hit, route);
                    if (!enriched.equals(hit)) {
                        CACHE.put(key, enriched);
                        CACHE_AT.put(key, Long.valueOf(System.currentTimeMillis()));
                        return enriched;
                    }
                }
                return hit;
            }
        }
        List<String> blocks = new ArrayList<>();
        String b;
        b = fromIpWhoIs(ip, route); if (b != null) blocks.add(b);
        b = fromIpApiCom(ip, route); if (b != null) blocks.add(b);
        b = fromIpApiCo(ip, route); if (b != null) blocks.add(b);
        b = fromIpLocate(ip, route); if (b != null) blocks.add(b);
        b = fromIpInfo(ip, route); if (b != null) blocks.add(b);
        if (blocks.isEmpty()) return null;
        String merged = mergeKvBlocks(blocks, ip);
        if (kvGet(merged, "area").length() == 0) {
            merged = enrichBlockArea(merged, route);
        }
        CACHE.put(key, merged);
        CACHE_AT.put(key, Long.valueOf(System.currentTimeMillis()));
        return merged;
    }

    /** First non-empty value per field across provider blocks, in order. */
    static String mergeKvBlocks(List<String> blocks, String ip) {
        if (blocks == null || blocks.isEmpty()) return null;
        String[] fields = {
            "continent", "country", "country_code", "region", "city", "area",
            "postal", "timezone", "lat", "lon", "isp", "org", "asn",
        };
        Map<String, String> picked = new HashMap<>();
        for (String f : fields) {
            String v = "";
            for (String block : blocks) {
                String cand = kvGet(block, f);
                if (cand.length() == 0 && "region".equals(f)) cand = kvGet(block, "region_name");
                if (cand.length() > 0) {
                    v = cand;
                    break;
                }
            }
            picked.put(f, v);
        }
        List<String> providers = new ArrayList<>();
        for (String block : blocks) {
            String p = kvGet(block, "provider");
            if (p.length() > 0 && !providers.contains(p)) providers.add(p);
        }
        StringBuilder prov = new StringBuilder();
        for (int i = 0; i < providers.size(); i++) {
            if (i > 0) prov.append(" + ");
            prov.append(providers.get(i));
        }
        return kv(ip,
            picked.get("continent"), picked.get("country"), picked.get("country_code"),
            picked.get("region"), picked.get("city"), picked.get("area"),
            picked.get("postal"), picked.get("timezone"),
            picked.get("lat"), picked.get("lon"),
            picked.get("isp"), picked.get("org"), picked.get("asn"),
            prov.toString());
    }

    private static synchronized String lookupInternal(
        String rawIp, IpLookup.Route route, boolean enrichArea
    ) {
        String ip = FreeIpApi.normalizeIpLiteral(rawIp);
        if (ip.length() == 0 || route == null || !looksLikeIp(ip)) {
            return null;
        }
        String key = ip.toLowerCase(Locale.US);
        Long at = CACHE_AT.get(key);
        if (at != null && System.currentTimeMillis() - at.longValue() <= CACHE_MS) {
            String hit = CACHE.get(key);
            if (hit != null) {
                if (enrichArea && kvGet(hit, "area").length() == 0) {
                    String enriched = enrichBlockArea(hit, route);
                    if (!enriched.equals(hit)) {
                        CACHE.put(key, enriched);
                        CACHE_AT.put(key, Long.valueOf(System.currentTimeMillis()));
                        return enriched;
                    }
                }
                return hit;
            }
        }
        String block = fromIpWhoIs(ip, route);
        if (block == null) {
            block = fromIpApiCom(ip, route);
        }
        if (block == null) {
            block = fromIpApiCo(ip, route);
        }
        if (block != null) {
            if (enrichArea && kvGet(block, "area").length() == 0) {
                block = enrichBlockArea(block, route);
            }
            CACHE.put(key, block);
            CACHE_AT.put(key, Long.valueOf(System.currentTimeMillis()));
        }
        return block;
    }

    // ─── Endpoints ───────────────────────────────────────────────────────

    /** ipwho.is — HTTPS, both address families. */
    private static String fromIpWhoIs(String ip, IpLookup.Route route) {
        String body = fetch(route, "https://ipwho.is/" + FreeIpApi.urlEncodePath(ip));
        return parseIpWhoIsBody(ip, body);
    }

    static String parseIpWhoIsBody(String ip, String body) {
        if (body == null) return null;
        if ("false".equalsIgnoreCase(jsonPath(body, "success"))) return null;
        String outIp = jsonPath(body, "ip");
        if (ipDefinitelyDiffers(ip, outIp)) return null;
        String continent = jsonPath(body, "continent");
        String country = jsonPath(body, "country");
        String code = jsonPath(body, "country_code");
        String region = jsonPath(body, "region");
        String city = jsonPath(body, "city");
        String postal = jsonPath(body, "postal");
        String timezone = jsonPath(body, "timezone.id");
        String isp = jsonPath(body, "connection.isp");
        String org = jsonPath(body, "connection.org");
        String asnNum = jsonPath(body, "connection.asn");
        String lat = jsonPath(body, "latitude");
        String lon = jsonPath(body, "longitude");
        if (country.length() == 0 && city.length() == 0 && isp.length() == 0 && org.length() == 0) {
            return null;
        }
        if (isp.length() == 0) isp = org;
        return kv(ip, continent, country, code, region, city, "", postal, timezone,
            lat, lon, isp, org, asName(asnNum, org), "ipwho.is");
    }

    /** ip-api.com — includes district when available. */
    private static String fromIpApiCom(String ip, IpLookup.Route route) {
        String body = fetch(route, "http://ip-api.com/json/" + FreeIpApi.urlEncodePath(ip)
            + "?fields=status,message,query,continent,country,countryCode,region,regionName,district,city,zip,lat,lon,timezone,isp,org,as");
        return parseIpApiComBody(ip, body);
    }

    static String parseIpApiComBody(String ip, String body) {
        if (body == null) return null;
        if (!"success".equalsIgnoreCase(jsonPath(body, "status"))) return null;
        String outIp = jsonPath(body, "query");
        if (ipDefinitelyDiffers(ip, outIp)) return null;
        String continent = jsonPath(body, "continent");
        String country = jsonPath(body, "country");
        String code = jsonPath(body, "countryCode");
        String region = jsonPath(body, "regionName");
        if (region.length() == 0) region = jsonPath(body, "region");
        String city = jsonPath(body, "city");
        String area = cleanAreaPart(jsonPath(body, "district"), city, region, country);
        String postal = jsonPath(body, "zip");
        String timezone = jsonPath(body, "timezone");
        String isp = jsonPath(body, "isp");
        String org = jsonPath(body, "org");
        if (isp.length() == 0) isp = org;
        String asn = jsonPath(body, "as");
        // Blank-success responses (private/reserved ranges) must not stop the chain.
        if (country.length() == 0 && city.length() == 0 && isp.length() == 0 && org.length() == 0) {
            return null;
        }
        return kv(ip, continent, country, code, region, city, area, postal, timezone,
            jsonPath(body, "lat"), jsonPath(body, "lon"), isp, org, asn, "ip-api.com");
    }

    /** ipapi.co — HTTPS fallback. */
    private static String fromIpApiCo(String ip, IpLookup.Route route) {
        String body = fetch(route, "https://ipapi.co/" + FreeIpApi.urlEncodePath(ip) + "/json/");
        return parseIpApiCoBody(ip, body);
    }

    static String parseIpApiCoBody(String ip, String body) {
        if (body == null) return null;
        if ("true".equalsIgnoreCase(jsonPath(body, "error"))
            || jsonPath(body, "reason").length() > 0) {
            return null;
        }
        String outIp = jsonPath(body, "ip");
        if (ipDefinitelyDiffers(ip, outIp)) return null;
        String continent = continentName(jsonPath(body, "continent_code"));
        String country = jsonPath(body, "country_name");
        if (country.length() == 0) country = jsonPath(body, "country");
        String code = jsonPath(body, "country_code");
        String region = jsonPath(body, "region");
        String city = jsonPath(body, "city");
        String postal = jsonPath(body, "postal");
        String timezone = jsonPath(body, "timezone");
        String org = jsonPath(body, "org");
        String asn = asName(jsonPath(body, "asn"), org);
        if (country.length() == 0 && city.length() == 0 && org.length() == 0) return null;
        return kv(ip, continent, country, code, region, city, "", postal, timezone,
            jsonPath(body, "latitude"), jsonPath(body, "longitude"), org, org, asn, "ipapi.co");
    }

    /** IPLocate — full geo + ASN/company, free tier. */
    private static String fromIpLocate(String ip, IpLookup.Route route) {
        String body = fetch(route, "https://www.iplocate.io/api/lookup/"
            + FreeIpApi.urlEncodePath(ip));
        return parseIpLocateBody(ip, body);
    }

    static String parseIpLocateBody(String ip, String body) {
        if (body == null) return null;
        String outIp = jsonPath(body, "ip");
        if (ipDefinitelyDiffers(ip, outIp)) return null;
        String country = jsonPath(body, "country");
        String code = jsonPath(body, "country_code");
        String city = jsonPath(body, "city");
        String region = jsonPath(body, "subdivision");
        String postal = jsonPath(body, "postal_code");
        String timezone = jsonPath(body, "time_zone");
        String org = jsonPath(body, "asn.name");
        if (org.length() == 0) org = jsonPath(body, "company.name");
        String isp = jsonPath(body, "company.name");
        if (isp.length() == 0) isp = org;
        String asn = asName(jsonPath(body, "asn.asn"), org);
        if (country.length() == 0 && city.length() == 0 && org.length() == 0) return null;
        return kv(ip, jsonPath(body, "continent"), country, code, region, city, "",
            postal, timezone, jsonPath(body, "latitude"), jsonPath(body, "longitude"),
            isp, org, asn, "iplocate.io");
    }

    /** IPinfo free tier — geo + org + hostname (no reputation flags). */
    private static String fromIpInfo(String ip, IpLookup.Route route) {
        String body = fetch(route, "https://ipinfo.io/"
            + FreeIpApi.urlEncodePath(ip) + "/json");
        return parseIpInfoBody(ip, body);
    }

    static String parseIpInfoBody(String ip, String body) {
        if (body == null) return null;
        String outIp = jsonPath(body, "ip");
        if (ipDefinitelyDiffers(ip, outIp)) return null;
        String code = jsonPath(body, "country");
        String country = code.length() == 2
            ? new java.util.Locale("", code).getDisplayCountry(java.util.Locale.US) : "";
        String city = jsonPath(body, "city");
        String region = jsonPath(body, "region");
        String postal = jsonPath(body, "postal");
        String timezone = jsonPath(body, "timezone");
        String org = jsonPath(body, "org");
        String lat = "";
        String lon = "";
        String loc = jsonPath(body, "loc");
        int comma = loc.indexOf(',');
        if (comma > 0) {
            lat = loc.substring(0, comma).trim();
            lon = loc.substring(comma + 1).trim();
        }
        if (country.length() == 0 && city.length() == 0 && org.length() == 0) return null;
        return kv(ip, "", country, code, region, city, "", postal, timezone,
            lat, lon, org, org, org, "ipinfo.io");
    }

    // ─── Sub-city area enrichment ────────────────────────────────────────

    /**
     * Fill {@code area} (and missing {@code postal}) from coordinate reverse
     * geocoding when the GeoIP endpoint did not supply a sub-city area.
     */
    static String enrichBlockArea(String block, IpLookup.Route route) {
        if (block == null || !block.startsWith("OK") || route == null) return block;
        if (kvGet(block, "area").length() > 0) return block;
        String latStr = kvGet(block, "lat");
        String lonStr = kvGet(block, "lon");
        double lat, lon;
        try {
            lat = Double.parseDouble(latStr);
            lon = Double.parseDouble(lonStr);
        } catch (Exception e) {
            return block;
        }
        if (Double.isNaN(lat) || Double.isNaN(lon) || (lat == 0.0 && lon == 0.0)
            || lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) {
            return block;
        }
        String city = kvGet(block, "city");
        String region = kvGet(block, "region");
        String country = kvGet(block, "country");
        String existingPostal = kvGet(block, "postal");

        String coordKey = String.format(Locale.US, "%.4f,%.4f", lat, lon);
        String[] resolved = getCachedArea(coordKey);
        if (resolved == null) {
            String photonUrl = String.format(Locale.US,
                "https://photon.komoot.io/reverse?lat=%.6f&lon=%.6f", lat, lon);
            resolved = parsePhotonArea(fetch(route, photonUrl), city, region, country);
            if (resolved[0].length() == 0 || resolved[1].length() == 0) {
                String bdcUrl = String.format(Locale.US,
                    "https://api.bigdatacloud.net/data/reverse-geocode-client?latitude=%.6f&longitude=%.6f&localityLanguage=en",
                    lat, lon);
                String[] bdc = parseBigDataCloudArea(fetch(route, bdcUrl), city, region, country);
                if (resolved[0].length() == 0 && bdc[0].length() > 0) resolved[0] = bdc[0];
                if (resolved[1].length() == 0 && bdc[1].length() > 0) resolved[1] = bdc[1];
            }
            // Only cache positive results: a transient network failure must
            // not suppress the area for the whole cache window.
            if (resolved[0].length() > 0 || resolved[1].length() > 0) {
                putCachedArea(coordKey, resolved);
            }
        }

        String area = resolved[0];
        String postal = existingPostal.length() > 0 ? existingPostal : resolved[1];
        if (area.length() == 0 && postal.equals(existingPostal)) return block;
        return upsertKvFields(block, area, postal);
    }

    private static synchronized String[] getCachedArea(String coordKey) {
        Long at = AREA_CACHE_AT.get(coordKey);
        if (at != null && System.currentTimeMillis() - at.longValue() <= AREA_CACHE_MS) {
            return AREA_CACHE.get(coordKey);
        }
        return null;
    }

    private static synchronized void putCachedArea(String coordKey, String[] resolved) {
        AREA_CACHE.put(coordKey, resolved);
        AREA_CACHE_AT.put(coordKey, Long.valueOf(System.currentTimeMillis()));
    }

    /** Extract {@code {area, postal}} from Photon GeoJSON properties. */
    static String[] parsePhotonArea(String body, String city, String region, String country) {
        if (body == null || body.length() == 0) return new String[]{"", ""};
        String feature = firstArrayObject(body, "features");
        if (feature.length() == 0) return new String[]{"", ""};
        String props = objectAt(feature, "properties");
        if (props.length() == 0) return new String[]{"", ""};

        List<String> parts = new ArrayList<>();
        addAreaCandidate(parts, jsonPath(props, "neighbourhood"), city, region, country);
        addAreaCandidate(parts, jsonPath(props, "suburb"), city, region, country);
        addAreaCandidate(parts, jsonPath(props, "quarter"), city, region, country);
        addAreaCandidate(parts, jsonPath(props, "locality"), city, region, country);
        addAreaCandidate(parts, jsonPath(props, "district"), city, region, country);
        if (parts.isEmpty()) {
            addAreaCandidate(parts, jsonPath(props, "county"), city, region, country);
        }
        String area = joinTopTwo(parts);
        String postal = jsonPath(props, "postcode");
        return new String[]{area, postal};
    }

    /** Extract {@code {area, postal}} from BigDataCloud reverse-geocode JSON. */
    static String[] parseBigDataCloudArea(String body, String city, String region, String country) {
        if (body == null || body.length() == 0) return new String[]{"", ""};
        List<String> parts = new ArrayList<>();
        addAreaCandidate(parts, jsonPath(body, "locality"), city, region, country);
        // Check administrative levels finer than city (adminLevel >= 9).
        String adminObj = deepAdminName(body, 9, city, region, country);
        addAreaCandidate(parts, adminObj, city, region, country);
        if (parts.isEmpty()) {
            addAreaCandidate(parts, deepAdminName(body, 6, city, region, country),
                city, region, country);
        }
        String area = joinTopTwo(parts);
        String postal = jsonPath(body, "postcode");
        return new String[]{area, postal};
    }

    private static String deepAdminName(
        String json, int minLevel, String city, String region, String country
    ) {
        int arrStart = findArrayStart(json, "administrative");
        if (arrStart < 0) return "";
        int end = matchBlock(json, arrStart);
        if (end < 0) return "";
        String arr = json.substring(arrStart, end + 1);
        int bestLevel = -1;
        String bestName = "";
        int i = 0;
        while (i < arr.length()) {
            int objStart = arr.indexOf('{', i);
            if (objStart < 0) break;
            int objEnd = matchBlock(arr, objStart);
            if (objEnd < 0) break;
            String obj = arr.substring(objStart, objEnd + 1);
            String lvlStr = jsonPath(obj, "adminLevel");
            int lvl = -1;
            try { lvl = Integer.parseInt(lvlStr); } catch (Exception ignored) {}
            if (lvl >= minLevel && lvl >= bestLevel) {
                String cand = cleanAreaPart(jsonPath(obj, "name"), city, region, country);
                if (cand.length() > 0) {
                    bestLevel = lvl;
                    bestName = cand;
                }
            }
            i = objEnd + 1;
        }
        return bestName;
    }

    private static void addAreaCandidate(
        List<String> out, String raw, String city, String region, String country
    ) {
        String c = cleanAreaPart(raw, city, region, country);
        if (c.length() == 0) return;
        for (int i = 0; i < out.size(); i++) {
            if (out.get(i).equalsIgnoreCase(c)) return;
        }
        out.add(c);
    }

    private static String joinTopTwo(List<String> parts) {
        if (parts.isEmpty()) return "";
        if (parts.size() == 1) return parts.get(0);
        return parts.get(0) + ", " + parts.get(1);
    }

    static String cleanAreaPart(String raw, String city, String region, String country) {
        if (raw == null) return "";
        String s = raw.trim();
        if (s.length() == 0 || "null".equalsIgnoreCase(s)) return "";
        if (city != null && s.equalsIgnoreCase(city.trim())) return "";
        if (region != null && s.equalsIgnoreCase(region.trim())) return "";
        if (country != null && s.equalsIgnoreCase(country.trim())) return "";
        return s;
    }

    private static String upsertKvFields(String block, String area, String postal) {
        String[] lines = block.split("\n");
        StringBuilder sb = new StringBuilder();
        boolean wroteArea = false;
        boolean wrotePostal = false;
        for (String line : lines) {
            if (line.startsWith("area=")) {
                sb.append("area=").append(nz(area)).append('\n');
                wroteArea = true;
            } else if (line.startsWith("postal=")) {
                sb.append("postal=").append(nz(postal)).append('\n');
                wrotePostal = true;
            } else {
                sb.append(line).append('\n');
            }
        }
        if (!wroteArea && area != null && area.length() > 0) {
            sb.append("area=").append(area).append('\n');
        }
        if (!wrotePostal && postal != null && postal.length() > 0) {
            sb.append("postal=").append(postal).append('\n');
        }
        return sb.toString().trim();
    }

    private static String kvGet(String block, String key) {
        String prefix = key + "=";
        for (String line : block.split("\n")) {
            if (line.startsWith(prefix)) return line.substring(prefix.length()).trim();
        }
        return "";
    }

    private static String fetch(IpLookup.Route route, String url) {
        try {
            return route.fetch(url);
        } catch (Exception e) {
            return null;
        }
    }

    // ─── Helpers ─────────────────────────────────────────────────────────

    private static String kv(
        String ip, String continent, String country, String countryCode,
        String region, String city, String area, String postal, String timezone,
        String lat, String lon, String isp, String org, String asn
    ) {
        return kv(ip, continent, country, countryCode, region, city, area, postal,
            timezone, lat, lon, isp, org, asn, "");
    }

    private static String kv(
        String ip, String continent, String country, String countryCode,
        String region, String city, String area, String postal, String timezone,
        String lat, String lon, String isp, String org, String asn, String provider
    ) {
        return "OK\nip=" + nz(ip)
            + "\ncontinent=" + nz(continent)
            + "\ncountry=" + nz(country)
            + "\ncountry_code=" + nz(countryCode)
            + "\nregion=" + nz(region)
            + "\nregion_name=" + nz(region)
            + "\ncity=" + nz(city)
            + "\narea=" + nz(area)
            + "\npostal=" + nz(postal)
            + "\ntimezone=" + nz(timezone)
            + "\nlat=" + nz(lat)
            + "\nlon=" + nz(lon)
            + "\nisp=" + nz(isp)
            + "\norg=" + nz(org)
            + "\nasn=" + nz(asn)
            + "\nprovider=" + nz(provider);
    }

    static String continentName(String code) {
        if (code == null) return "";
        switch (code.trim().toUpperCase(Locale.US)) {
            case "AF": return "Africa";
            case "AN": return "Antarctica";
            case "AS": return "Asia";
            case "EU": return "Europe";
            case "NA": return "North America";
            case "OC": return "Oceania";
            case "SA": return "South America";
            default: return code.trim();
        }
    }

    /** "15169" + "Google LLC" -> "AS15169 Google LLC". */
    private static String asName(String asnNumber, String org) {
        String n = nz(asnNumber);
        String o = nz(org);
        if (n.length() == 0) return o;
        if (n.startsWith("AS")) return o.length() > 0 ? n + " " + o : n;
        return o.length() > 0 ? "AS" + n + " " + o : "AS" + n;
    }

    static boolean ipDefinitelyDiffers(String requested, String returned) {
        if (requested == null || requested.length() == 0) return false;
        if (returned == null || returned.length() == 0) return false;
        String a = requested.trim();
        String b = returned.trim();
        if (a.equalsIgnoreCase(b)) return false;
        if (a.indexOf(':') < 0 && b.indexOf(':') < 0) {
            // Both IPv4 literals: a different dotted-quad is a definite mismatch.
            if (isDottedQuad(a) && isDottedQuad(b)) return !a.equals(b);
            return false;
        }
        if (a.indexOf(':') >= 0 && b.indexOf(':') >= 0) {
            String ea = expandIpv6(a);
            String eb = expandIpv6(b);
            if (ea != null && eb != null) return !ea.equals(eb);
        }
        return false;
    }

    /** True for a strict dotted-quad IPv4 literal. */
    private static boolean isDottedQuad(String s) {
        if (s == null) return false;
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.length() == 0 || p.length() > 3) return false;
            for (int i = 0; i < p.length(); i++) {
                if (!Character.isDigit(p.charAt(i))) return false;
            }
            try {
                if (Integer.parseInt(p) > 255) return false;
            } catch (Exception e) {
                return false;
            }
        }
        return true;
    }

    /** Expand an IPv6 literal to eight lowercase hex groups, or null. */
    static String expandIpv6(String ip) {
        if (ip == null) return null;
        String s = ip.trim().toLowerCase(Locale.US);
        if (s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length() - 1);
        int pct = s.indexOf('%');
        if (pct > 0) s = s.substring(0, pct);
        if (s.indexOf(':') < 0) return null;
        String head;
        String tail = "";
        int dbl = s.indexOf("::");
        if (dbl >= 0) {
            head = s.substring(0, dbl);
            tail = s.substring(dbl + 2);
        } else {
            head = s;
        }
        String[] hp = head.length() > 0 ? head.split(":", -1) : new String[0];
        String[] tp = tail.length() > 0 ? tail.split(":", -1) : new String[0];
        if (hp.length + tp.length > 8) return null;
        String[] groups = new String[8];
        for (int i = 0; i < 8; i++) groups[i] = "0000";
        for (int i = 0; i < hp.length; i++) {
            groups[i] = normGroup(hp[i]);
            if (groups[i] == null) return null;
        }
        for (int i = 0; i < tp.length; i++) {
            groups[8 - tp.length + i] = normGroup(tp[i]);
            if (groups[8 - tp.length + i] == null) return null;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i > 0) sb.append(':');
            sb.append(groups[i]);
        }
        return sb.toString();
    }

    private static String normGroup(String group) {
        if (group == null || group.length() == 0 || group.length() > 4) return null;
        for (int i = 0; i < group.length(); i++) {
            char c = group.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) return null;
        }
        String v = group;
        while (v.length() < 4) v = "0" + v;
        return v;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    static boolean looksLikeIp(String ip) {
        if (ip == null || ip.length() < 2) return false;
        if (ip.indexOf('<') >= 0 || ip.indexOf(' ') >= 0) return false;
        if (ip.startsWith("::")) return ip.indexOf(':') >= 0;
        return ip.indexOf('.') > 0 || ip.indexOf(':') > 0;
    }

    // ─── Minimal JSON reader ─────────────────────────────────────────────

    private static int findKeyColon(String scope, String key) {
        String pat = '"' + key + '"';
        int from = 0;
        while (from < scope.length()) {
            int at = scope.indexOf(pat, from);
            if (at < 0) return -1;
            int after = at + pat.length();
            while (after < scope.length() && Character.isWhitespace(scope.charAt(after))) after++;
            if (after < scope.length() && scope.charAt(after) == ':') {
                return after;
            }
            from = at + pat.length();
        }
        return -1;
    }

    private static int findArrayStart(String json, String key) {
        int colon = findKeyColon(json, key);
        if (colon < 0) return -1;
        int start = colon + 1;
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) start++;
        if (start < json.length() && json.charAt(start) == '[') return start;
        return -1;
    }

    private static String firstArrayObject(String json, String arrayKey) {
        int arrStart = findArrayStart(json, arrayKey);
        if (arrStart < 0) return "";
        int arrEnd = matchBlock(json, arrStart);
        if (arrEnd < 0) return "";
        int objStart = json.indexOf('{', arrStart + 1);
        if (objStart < 0 || objStart >= arrEnd) return "";
        int objEnd = matchBlock(json, objStart);
        if (objEnd < 0 || objEnd > arrEnd) return "";
        return json.substring(objStart, objEnd + 1);
    }

    private static String objectAt(String json, String key) {
        int colon = findKeyColon(json, key);
        if (colon < 0) return "";
        int start = colon + 1;
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) start++;
        if (start < json.length() && json.charAt(start) == '{') {
            int end = matchBlock(json, start);
            if (end >= 0) return json.substring(start, end + 1);
        }
        return "";
    }

    /**
     * Read a scalar by dotted path, e.g. {@code connection.isp} or
     * {@code timezone.id}. Returns {@code ""} when absent or JSON {@code null}.
     */
    static String jsonPath(String json, String path) {
        if (json == null || json.length() == 0 || path == null || path.length() == 0) {
            return "";
        }
        String scope = json;
        String[] parts = path.split("\\.");
        for (int i = 0; i < parts.length; i++) {
            String key = parts[i];
            int colon = findKeyColon(scope, key);
            if (colon < 0) return "";
            int start = colon + 1;
            while (start < scope.length() && Character.isWhitespace(scope.charAt(start))) {
                start++;
            }
            if (start >= scope.length()) return "";
            char c = scope.charAt(start);
            boolean last = (i == parts.length - 1);
            if (c == '{' || c == '[') {
                if (last) return "";
                int end = matchBlock(scope, start);
                if (end < 0) return "";
                scope = scope.substring(start, end + 1);
                continue;
            }
            if (!last) return "";
            return readScalar(scope, start);
        }
        return "";
    }

    private static int matchBlock(String s, int start) {
        char open = s.charAt(start);
        char close = open == '{' ? '}' : ']';
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            if (c == '"') {
                inString = true;
            } else if (c == open) {
                depth++;
            } else if (c == close) {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    private static String readScalar(String s, int start) {
        if (start >= s.length()) return "";
        if (s.charAt(start) != '"') {
            int end = start;
            while (end < s.length()) {
                char c = s.charAt(end);
                if (c == ',' || c == '}' || c == ']' || Character.isWhitespace(c)) break;
                end++;
            }
            String bare = s.substring(start, end);
            return "null".equals(bare) ? "" : bare;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = start + 1; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char esc = s.charAt(++i);
                if (esc == 'u' && i + 4 < s.length()) {
                    try {
                        sb.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                        i += 4;
                    } catch (Exception ignored) {
                    }
                } else if (esc == 'n') {
                    sb.append('\n');
                } else if (esc == 't') {
                    sb.append('\t');
                } else {
                    sb.append(esc);
                }
                continue;
            }
            if (c == '"') break;
            sb.append(c);
        }
        return sb.toString();
    }
}
