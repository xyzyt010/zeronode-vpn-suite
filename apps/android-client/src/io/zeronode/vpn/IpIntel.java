package io.zeronode.vpn;

import android.content.Context;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * In-app IP reputation/intel fan-out + unified verdict.
 *
 * <p>This is the Android replication of the self-hosted ip.yellod.dpdns.org
 * intel layer (no calls to that server from the app): a set of free, no-key
 * providers are queried in parallel through the caller's {@link IpLookup.Route},
 * every answer is normalised to one card shape, and a single pessimistic
 * merge algorithm produces the verdict:</p>
 *
 * <pre>
 * abuse &gt; Tor &gt; VPN &gt; proxy &gt; datacenter   (first flag a source sets is its only vote)
 * risk follows the flag tier, never the raw provider score alone
 * </pre>
 *
 * <p>Offline mode uses the downloaded intel feeds instead: Tor bulk exit list
 * + IPsum blocklist score + the curated cloud-ASN/hosting-keyword self-DB
 * card — zero network, the same verdict math.</p>
 */
final class IpIntel {
    private IpIntel() {
    }

    /** Final merged verdict attached to {@link IpLookup.Details}. */
    static final class Intel {
        final String level;
        final String title;
        final String subtitle;
        final int risk;
        final boolean abuser;
        final boolean tor;
        final boolean vpn;
        final boolean proxy;
        final boolean datacenter;
        final boolean mobile;
        final String hostname;
        final String sourcesText;
        final String signalsText;
        final int sourcesOk;

        Intel(String level, String title, String subtitle, int risk,
              boolean abuser, boolean tor, boolean vpn, boolean proxy,
              boolean datacenter, boolean mobile, String hostname,
              String sourcesText, String signalsText, int sourcesOk) {
            this.level = level == null ? "" : level;
            this.title = title == null ? "" : title;
            this.subtitle = subtitle == null ? "" : subtitle;
            this.risk = risk;
            this.abuser = abuser;
            this.tor = tor;
            this.vpn = vpn;
            this.proxy = proxy;
            this.datacenter = datacenter;
            this.mobile = mobile;
            this.hostname = hostname == null ? "" : hostname;
            this.sourcesText = sourcesText == null ? "" : sourcesText;
            this.signalsText = signalsText == null ? "" : signalsText;
            this.sourcesOk = sourcesOk;
        }
    }

    /** One provider's normalised answer. */
    private static final class Card {
        final String id;
        final String name;
        boolean ok;
        boolean skipped;
        String error = "";
        String detail = "";
        String hostname = "";
        boolean abuser;
        boolean tor;
        boolean vpn;
        boolean proxy;
        boolean datacenter;
        boolean mobile;
        int risk;
        final List<String> signals = new ArrayList<>();

        Card(String id, String name) {
            this.id = id;
            this.name = name;
        }

        void signal(String s) {
            if (s != null && s.trim().length() > 0) signals.add(s.trim());
        }
    }

    // ── Verdict constants (identical tiers to the reference site) ─────────
    private static final String[] FLAG_ORDER = {"abuser", "tor", "vpn", "proxy", "datacenter"};
    private static final Map<String, Integer> FLAG_BASE = new HashMap<>();
    static {
        FLAG_BASE.put("abuser", 85);
        FLAG_BASE.put("tor", 80);
        FLAG_BASE.put("vpn", 60);
        FLAG_BASE.put("proxy", 50);
        FLAG_BASE.put("datacenter", 25);
    }

    private static final long CACHE_MS = 24L * 60L * 60L * 1000L;
    private static final long ERROR_CACHE_MS = 5L * 60L * 1000L;
    private static final Map<String, Intel> CACHE = new HashMap<>();
    private static final Map<String, Long> CACHE_AT = new HashMap<>();

    private static Set<String> torBulkCache;
    private static long torBulkAtMs;

    /** Curated cloud/VPN ASNs for the offline self-DB card. */
    private static final Set<Integer> CLOUD_ASNS = new HashSet<>();
    static {
        int[] asns = {
            16509, 14618,                 // AWS
            15169, 396982, 19527,         // Google
            8075, 8068, 12076,            // Microsoft Azure
            14061,                        // DigitalOcean
            24940, 12876,                 // Hetzner
            16276, 16276, 35540,          // OVH
            13335,                        // Cloudflare
            63949, 6695, 19905,           // Linode / Akamai
            45102, 37963, 55992,          // Alibaba Cloud
            31898, 20115,                 // Oracle Cloud
            36351, 54825,                 // IBM SoftLayer
            204338, 62676, 9009,          // Mullvad / Proton / M247 (VPN/hosting)
            39351, 45609, 12816,          // misc hosting
            13335, 209242, 397391,
        };
        for (int a : asns) CLOUD_ASNS.add(Integer.valueOf(a));
    }

    private static final String[] HOSTING_KEYWORDS = {
        "amazon", "aws", "google cloud", "microsoft", "azure", "cloudflare",
        "digitalocean", "digital ocean", "hetzner", "ovh", "linode", "akamai",
        "alibaba cloud", "oracle cloud", "ibm cloud", "vultr", "kamatera",
        "servers.com", "hostwinds", "contabo", "m247", "datacenter",
        "data center", "hosting", "cloud", "vpn", "proxy",
    };

    // ── Public entry points ───────────────────────────────────────────────

    /** Full live fan-out. {@code base} supplies ASN/org for the self-DB card. */
    static Intel fetchIntel(String rawIp, IpLookup.Route route, IpLookup.Details base) {
        String ip = FreeIpApi.normalizeIpLiteral(rawIp);
        if (ip.length() == 0 || route == null || !looksLikeIp(ip)) {
            return unknownIntel();
        }
        String key = ip.toLowerCase(Locale.US);
        synchronized (CACHE) {
            Intel hit = CACHE.get(key);
            Long at = CACHE_AT.get(key);
            if (hit != null && at != null) {
                long ttl = hit.sourcesOk > 0 ? CACHE_MS : ERROR_CACHE_MS;
                if (System.currentTimeMillis() - at.longValue() <= ttl) return hit;
            }
        }
        final String q = ip;
        final IpLookup.Route transport = route;
        final List<Card> cards = Collections.synchronizedList(new ArrayList<Card>());
        cards.add(selfDbCard(base));

        ExecutorService pool = Executors.newFixedThreadPool(6);
        List<Future<?>> futures = new ArrayList<>();
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return proxycheck(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return ipApi(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return shodan(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return noc(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return dnsRobot(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return ipFastCheck(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return ipSnapshot(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return ip2LocationFree(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return ipLocate(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return stopForumSpam(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return blocklistDe(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return dnsbl(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return ipInfo(q, transport); } }));
        futures.add(pool.submit(new Callable<Card>() {
            @Override public Card call() { return torBulk(q, transport); } }));

        long deadline = System.currentTimeMillis() + 12000L;
        for (Future<?> f : futures) {
            try {
                long wait = Math.max(0L, deadline - System.currentTimeMillis());
                Object r = f.get(wait, TimeUnit.MILLISECONDS);
                if (r instanceof Card) cards.add((Card) r);
            } catch (Exception ignored) {
                // Timed-out / failed provider: simply contributes no card.
            }
        }
        pool.shutdownNow();

        Intel intel = verdict(cards);
        synchronized (CACHE) {
            if (CACHE.size() > 6000) {
                CACHE.clear();
                CACHE_AT.clear();
            }
            CACHE.put(key, intel);
            CACHE_AT.put(key, Long.valueOf(System.currentTimeMillis()));
        }
        return intel;
    }

    /** Offline verdict from the downloaded intel feeds + self-DB card. No network. */
    static Intel offlineIntel(Context ctx, IpLookup.Details base) {
        List<Card> cards = new ArrayList<>();
        cards.add(selfDbCard(base));
        String ip = base != null ? base.ip : "";
        if (ctx != null && ip.length() > 0) {
            Card tor = new Card("tor-db", "Tor exit list (downloaded)");
            if (OfflineIpDb.hasTorExitList(ctx)) {
                tor.ok = true;
                if (OfflineIpDb.isTorExit(ctx, ip)) {
                    tor.tor = true;
                    tor.risk = 80;
                    tor.signal("listed Tor exit node");
                } else {
                    tor.signal("not a current Tor exit");
                }
            } else {
                tor.skipped = true;
            }
            cards.add(tor);

            Card ipsum = new Card("ipsum", "IPsum blocklists (downloaded)");
            if (OfflineIpDb.hasIpsumList(ctx)) {
                ipsum.ok = true;
                int score = OfflineIpDb.ipsumScore(ctx, ip);
                if (score > 0) {
                    ipsum.abuser = true;
                    ipsum.risk = Math.min(100, 20 + 10 * score);
                    ipsum.signal("listed on " + score + " blocklists (IPsum)");
                }
            } else {
                ipsum.skipped = true;
            }
            cards.add(ipsum);
        }
        return verdict(cards);
    }

    private static Intel unknownIntel() {
        return new Intel("unknown", "Unknown", "No reputation source answered.", 0,
            false, false, false, false, false, false, "", "", "", 0);
    }

    // ── Unified verdict (pessimistic, first-flag-wins per source) ─────────
    static Intel verdict(List<Card> cards) {
        Map<String, Integer> votes = new HashMap<>();
        for (String f : FLAG_ORDER) votes.put(f, Integer.valueOf(0));
        boolean anyAbuser = false, anyTor = false, anyVpn = false;
        boolean anyProxy = false, anyDc = false, anyMobile = false;
        String hostname = "";
        List<String> reasons = new ArrayList<>();
        List<String> okSources = new ArrayList<>();
        int sourcesOk = 0;
        int risk = 0;

        for (Card c : cards) {
            if (c == null || !c.ok || c.skipped) continue;
            sourcesOk++;
            okSources.add(c.name);
            if (hostname.length() == 0 && c.hostname.length() > 0) hostname = c.hostname;
            anyAbuser |= c.abuser;
            anyTor |= c.tor;
            anyVpn |= c.vpn;
            anyProxy |= c.proxy;
            anyDc |= c.datacenter;
            anyMobile |= c.mobile;
            for (String s : c.signals) {
                if (s.length() > 0) reasons.add(c.name + ": " + s);
            }
            String first = null;
            if (c.abuser) first = "abuser";
            else if (c.tor) first = "tor";
            else if (c.vpn) first = "vpn";
            else if (c.proxy) first = "proxy";
            else if (c.datacenter) first = "datacenter";
            if (first != null) {
                votes.put(first, Integer.valueOf(votes.get(first).intValue() + 1));
                int base = FLAG_BASE.get(first).intValue();
                int cand;
                if ("abuser".equals(first)) {
                    cand = Math.max(85, c.risk);
                } else {
                    cand = Math.max(base, Math.min(c.risk, base + 5));
                }
                if (cand > risk) risk = cand;
            }
        }

        String level = "unknown";
        if (sourcesOk > 0) {
            level = "clean";
            for (String f : FLAG_ORDER) {
                if (votes.get(f).intValue() > 0) {
                    level = f;
                    break;
                }
            }
        }
        int v = votes.get(level) == null ? 0 : votes.get(level).intValue();
        if ("abuser".equals(level)) {
            risk = Math.min(100, risk + Math.min(15, 4 * Math.max(0, v - 1)));
            if (v >= 2) risk = Math.max(risk, 70);
            if (v >= 3) risk = Math.max(risk, 80);
            if (v >= 5) risk = Math.max(risk, 90);
        } else if ("tor".equals(level)) {
            risk = Math.max(risk, 80);
        } else if ("vpn".equals(level) || "proxy".equals(level)) {
            risk = Math.max(risk, 60);
        } else if ("datacenter".equals(level)) {
            risk = Math.max(risk, 25);
        } else if ("clean".equals(level)) {
            risk = 0;
        }

        String title;
        String subtitle;
        switch (level) {
            case "abuser":
                title = "Abusive / malicious IP";
                subtitle = "At least one source reports abuse, spam or malware activity.";
                break;
            case "tor":
                title = "Tor exit node";
                subtitle = "This address is currently used as a Tor exit relay.";
                break;
            case "vpn":
                title = "VPN endpoint";
                subtitle = "This address looks like a commercial VPN exit.";
                break;
            case "proxy":
                title = "Proxy endpoint";
                subtitle = "This address looks like a proxy / anonymiser endpoint.";
                break;
            case "datacenter":
                title = "Datacenter / hosting";
                subtitle = "Hosting or cloud network range, not a residential access IP.";
                break;
            case "clean":
                title = "No flags";
                subtitle = "No source flagged this address.";
                risk = 0;
                break;
            default:
                title = "Unknown";
                subtitle = "No reputation source answered.";
                risk = 0;
                break;
        }
        if (reasons.size() > 12) reasons = new ArrayList<>(reasons.subList(0, 12));
        return new Intel(level, title, subtitle, risk,
            anyAbuser, anyTor, anyVpn, anyProxy, anyDc, anyMobile, hostname,
            join(okSources, " + "), join(reasons, " · "), sourcesOk);
    }

    // ── Self-DB card (ASN/org heuristic, works live and offline) ──────────
    private static Card selfDbCard(IpLookup.Details base) {
        Card c = new Card("self-db", "Self-hosted DB");
        c.ok = true;
        if (base == null) return c;
        int asn = parseAsnNumber(base.asn);
        String org = firstNonEmpty(base.org, firstNonEmpty(base.isp, base.asn));
        c.detail = org;
        if (asn > 0 && CLOUD_ASNS.contains(Integer.valueOf(asn))) {
            c.datacenter = true;
            c.risk = 25;
            c.signal("ASN AS" + asn + " is a known cloud/hosting network"
                + (org.length() > 0 ? " (" + org + ")" : ""));
            return c;
        }
        String hay = (org + " " + base.isp).toLowerCase(Locale.US);
        for (String kw : HOSTING_KEYWORDS) {
            if (hay.contains(kw)) {
                c.datacenter = true;
                c.risk = 25;
                c.signal("organisation looks like hosting/cloud/VPN (" + org + ")");
                break;
            }
        }
        return c;
    }

    static int parseAsnNumber(String asnText) {
        if (asnText == null) return 0;
        String s = asnText.trim().toUpperCase(Locale.US);
        if (s.startsWith("AS")) s = s.substring(2).trim();
        StringBuilder digits = new StringBuilder();
        for (int i = 0; i < s.length() && Character.isDigit(s.charAt(i)); i++) {
            digits.append(s.charAt(i));
        }
        if (digits.length() == 0) return 0;
        try {
            return Integer.parseInt(digits.toString());
        } catch (Exception e) {
            return 0;
        }
    }

    // ── Live providers (free, no key) ─────────────────────────────────────

    private static Card proxycheck(String ip, IpLookup.Route route) {
        Card c = new Card("proxycheck", "ProxyCheck.io");
        try {
            String body = fetch(route, "https://proxycheck.io/v2/"
                + FreeIpApi.urlEncodePath(ip) + "?vpn=1&asn=1");
            if (body == null) throw new Exception("no response");
            String type = json(body, "type");
            String proxy = json(body, "proxy");
            c.ok = true;
            c.detail = firstNonEmpty(json(body, "provider"), type);
            if ("TOR".equalsIgnoreCase(type)) {
                c.tor = true; c.risk = 80; c.signal("type TOR");
            } else if ("VPN".equalsIgnoreCase(type)) {
                c.vpn = true; c.risk = 60; c.signal("type VPN");
            } else if ("yes".equalsIgnoreCase(proxy)) {
                c.proxy = true; c.risk = 50; c.signal("proxy=yes");
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card ipApi(String ip, IpLookup.Route route) {
        Card c = new Card("ip-api", "IP-API.com");
        try {
            String body = fetch(route, "http://ip-api.com/json/"
                + FreeIpApi.urlEncodePath(ip)
                + "?fields=status,message,country,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,query");
            if (body == null || !"success".equalsIgnoreCase(json(body, "status"))) {
                throw new Exception("no success");
            }
            boolean hosting = jsonBool(body, "hosting");
            boolean proxy = jsonBool(body, "proxy");
            c.ok = true;
            c.mobile = jsonBool(body, "mobile");
            c.detail = firstNonEmpty(json(body, "org"), json(body, "isp"));
            if (hosting) {
                c.datacenter = true; c.risk = 25; c.signal("hosting");
            } else if (proxy) {
                // ip-api marks anycast/hosting ranges proxy=true; only vote
                // proxy when not already explained as hosting (site rule).
                c.proxy = true; c.risk = 50; c.signal("proxy");
            }
            if (c.mobile && !c.datacenter) c.signal("mobile network");
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card shodan(String ip, IpLookup.Route route) {
        Card c = new Card("shodan", "Shodan InternetDB");
        try {
            String body = fetch(route, "https://internetdb.shodan.io/"
                + FreeIpApi.urlEncodePath(ip));
            if (body == null) throw new Exception("no response");
            c.ok = true;
            String tags = arrayText(body, "tags");
            if (hasTag(tags, "compromised") || hasTag(tags, "malware")
                || hasTag(tags, "botnet") || hasTag(tags, "c2")
                || hasTag(tags, "spam") || hasTag(tags, "scanner")
                || hasTag(tags, "phishing")) {
                c.abuser = true; c.risk = 70; c.signal("Shodan tags: " + tags);
            }
            if (hasTag(tags, "tor")) { c.tor = true; c.risk = Math.max(c.risk, 80); c.signal("tag tor"); }
            if (hasTag(tags, "vpn")) { c.vpn = true; c.risk = Math.max(c.risk, 60); c.signal("tag vpn"); }
            if (hasTag(tags, "proxy")) { c.proxy = true; c.risk = Math.max(c.risk, 50); c.signal("tag proxy"); }
            if (hasTag(tags, "cloud") || hasTag(tags, "datacenter")) {
                c.datacenter = true; c.risk = Math.max(c.risk, 25); c.signal("tag cloud/datacenter");
            }
            String ports = arrayText(body, "ports");
            if (ports.length() > 0) c.detail = "open ports " + ports;
        } catch (Exception e) {
            // 404 = Shodan has no data for this IP: an ok, empty answer.
            c.ok = true;
            c.detail = "no data";
        }
        return c;
    }

    private static Card noc(String ip, IpLookup.Route route) {
        Card c = new Card("noc", "NOC/Outpost reputation");
        try {
            String body = fetch(route, "https://reputation.noc.org/api/?ip="
                + FreeIpApi.urlEncodePath(ip));
            if (body == null) throw new Exception("no response");
            c.ok = true;
            String[] keys = {"web_spam", "web_attacks", "botnet", "email_spam",
                "brute_force", "ddos"};
            boolean abuse = false;
            for (String k : keys) {
                if (jsonBool(body, "reputation." + k)) {
                    abuse = true;
                    c.signal(k.replace('_', ' '));
                }
            }
            if (jsonBool(body, "recommendations.block_traffic")) {
                abuse = true;
                c.signal("recommends blocking traffic");
            }
            if (abuse) { c.abuser = true; c.risk = 90; }
            if (jsonBool(body, "usage.is_tor")) { c.tor = true; c.risk = Math.max(c.risk, 80); c.signal("usage Tor"); }
            if (jsonBool(body, "usage.is_proxy")) { c.proxy = true; c.risk = Math.max(c.risk, 50); c.signal("usage proxy"); }
            if (jsonBool(body, "usage.is_hosting")) { c.datacenter = true; c.risk = Math.max(c.risk, 25); c.signal("usage hosting"); }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card dnsRobot(String ip, IpLookup.Route route) {
        Card c = new Card("dnsrobot", "DNS Robot blacklist");
        try {
            String body = fetch(route, "https://dnsrobot.net/api/v2/blacklist?ip="
                + FreeIpApi.urlEncodePath(ip));
            if (body == null) throw new Exception("no response");
            c.ok = true;
            boolean major = arrayNonEmpty(body, "major");
            boolean listed = arrayNonEmpty(body, "listed");
            if (major || listed) {
                c.abuser = true;
                c.risk = major ? 80 : 65;
                c.signal(major ? "major blacklist listing" : "blacklist listing");
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card ipFastCheck(String ip, IpLookup.Route route) {
        Card c = new Card("ipfastcheck", "IPFastcheck");
        try {
            String body = fetch(route, "https://ipfastcheck.com/short/"
                + FreeIpApi.urlEncodePath(ip));
            if (body == null) throw new Exception("no response");
            c.ok = true;
            int risk = parseInt(firstNonEmpty(
                json(body, "data.risk"), firstNonEmpty(json(body, "risk"), json(body, "data.risk_score"))));
            if (risk > 0) c.risk = risk;
            if (anyBool(body, "data.flags.fraud", "flags.fraud")) { c.abuser = true; c.signal("fraud flag"); }
            if (anyBool(body, "data.flags.scam", "flags.scam")) { c.abuser = true; c.signal("scam flag"); }
            if (anyBool(body, "data.flags.abuse", "flags.abuse")) { c.abuser = true; c.signal("abuse flag"); }
            if (anyBool(body, "data.flags.tor", "flags.tor", "data.is_tor")) { c.tor = true; c.signal("Tor flag"); }
            if (anyBool(body, "data.flags.vpn", "flags.vpn", "data.is_vpn")) { c.vpn = true; c.signal("VPN flag"); }
            if (anyBool(body, "data.flags.proxy", "flags.proxy")) { c.proxy = true; c.signal("proxy flag"); }
            if (anyBool(body, "data.flags.hosting", "flags.hosting", "data.is_hosting", "data.is_datacenter")) {
                c.datacenter = true; c.signal("hosting flag");
            }
            if (c.risk <= 0 && (c.abuser || c.tor || c.vpn || c.proxy || c.datacenter)) {
                c.risk = c.abuser ? 85 : c.tor ? 80 : c.vpn ? 60 : c.proxy ? 50 : 25;
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card ipSnapshot(String ip, IpLookup.Route route) {
        Card c = new Card("ipsnapshot", "IPSnapshot");
        try {
            String body = fetch(route, "https://ipsnapshot.com/api/ip/"
                + FreeIpApi.urlEncodePath(ip));
            if (body == null) throw new Exception("no response");
            c.ok = true;
            c.risk = parseInt(firstNonEmpty(json(body, "risk_score"),
                firstNonEmpty(json(body, "risk"), json(body, "score"))));
            if (jsonBool(body, "is_tor")) { c.tor = true; c.signal("Tor"); }
            if (jsonBool(body, "is_vpn")) { c.vpn = true; c.signal("VPN"); }
            if (jsonBool(body, "is_datacenter") || jsonBool(body, "is_hosting")) {
                c.datacenter = true; c.signal("datacenter");
            }
            if (jsonBool(body, "is_proxy")) { c.proxy = true; c.signal("proxy"); }
            if (c.risk <= 0 && (c.tor || c.vpn || c.proxy || c.datacenter)) {
                c.risk = c.tor ? 80 : c.vpn ? 60 : c.proxy ? 50 : 25;
            }
            c.detail = firstNonEmpty(json(body, "isp"), json(body, "org"));
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card ip2LocationFree(String ip, IpLookup.Route route) {
        Card c = new Card("ip2location-free", "IP2Location (keyless)");
        try {
            String body = fetch(route, "https://api.ip2location.io/?ip="
                + FreeIpApi.urlEncodePath(ip) + "&format=json");
            if (body == null) throw new Exception("no response");
            c.ok = true;
            String threat = json(body, "proxy.threat");
            String proxy = firstNonEmpty(json(body, "is_proxy"), json(body, "proxy.is_proxy"));
            if (threat.length() > 0 && !"none".equalsIgnoreCase(threat)
                && !"NONE".equals(threat)) {
                c.abuser = true; c.risk = 85; c.signal("proxy threat: " + threat);
            } else if ("true".equalsIgnoreCase(proxy) || "1".equals(proxy)) {
                c.proxy = true; c.risk = 45; c.signal("is_proxy");
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card ipLocate(String ip, IpLookup.Route route) {
        Card c = new Card("iplocate", "IPLocate");
        try {
            String body = fetch(route, "https://www.iplocate.io/api/lookup/"
                + FreeIpApi.urlEncodePath(ip));
            if (body == null) throw new Exception("no response");
            c.ok = true;
            if (jsonBool(body, "privacy.is_abuser")) { c.abuser = true; c.risk = 85; c.signal("abuser"); }
            if (jsonBool(body, "privacy.is_tor")) { c.tor = true; c.risk = Math.max(c.risk, 80); c.signal("Tor"); }
            if (jsonBool(body, "privacy.is_vpn")) { c.vpn = true; c.risk = Math.max(c.risk, 60); c.signal("VPN"); }
            if (jsonBool(body, "privacy.is_proxy") || jsonBool(body, "privacy.is_icloud_relay")) {
                c.proxy = true; c.risk = Math.max(c.risk, 50); c.signal("proxy");
            }
            if (jsonBool(body, "privacy.is_hosting")) {
                c.datacenter = true; c.risk = Math.max(c.risk, 25); c.signal("hosting");
            }
            c.detail = firstNonEmpty(json(body, "company.name"), json(body, "asn.name"));
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card stopForumSpam(String ip, IpLookup.Route route) {
        Card c = new Card("sfs", "StopForumSpam");
        try {
            String body = fetch(route, "https://www.stopforumspam.org/api?ip="
                + FreeIpApi.urlEncodePath(ip) + "&json");
            if (body == null) throw new Exception("no response");
            c.ok = true;
            int appears = parseInt(firstNonEmpty(json(body, "ip.appears"),
                json(body, "appears")));
            if (appears > 0) {
                c.abuser = true;
                c.risk = Math.min(60, 25 + 5 * appears);
                c.signal("forum-spam reports x" + appears);
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card blocklistDe(String ip, IpLookup.Route route) {
        Card c = new Card("blocklistde", "Blocklist.de");
        try {
            String body = fetch(route, "https://api.blocklist.de/api.php?ip="
                + FreeIpApi.urlEncodePath(ip) + "&action=attacks");
            if (body == null) throw new Exception("no response");
            c.ok = true;
            int attacks = parseInt(textAfter(body, "attacks:"));
            int reports = parseInt(textAfter(body, "reports:"));
            c.detail = attacks + " attacks, " + reports + " reports (30d)";
            if (attacks >= 5 || reports >= 1) {
                c.abuser = true;
                c.risk = (int) Math.min(70, 20 + 10 * Math.log10(attacks + 1) + 5 * reports);
                c.signal(attacks + " attacks / " + reports + " reports");
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card dnsbl(String ip, IpLookup.Route route) {
        Card c = new Card("dnsbl", "DNSBL checks");
        if (ip.indexOf(':') >= 0) {
            c.skipped = true;
            c.error = "IPv4 only";
            return c;
        }
        try {
            String[] octets = ip.split("\\.");
            if (octets.length != 4) throw new Exception("not IPv4");
            String rev = octets[3] + "." + octets[2] + "." + octets[1] + "." + octets[0];
            String[] zones = {
                "dnsbl.dronebl.org", "bl.spamcop.net", "dnsbl.sorbs.net",
                "b.barracudacentral.org", "psbl.surriel.com", "all.s5h.net",
                "dnsbl-1.uceprotect.net",
            };
            int listed = 0;
            List<String> hits = new ArrayList<>();
            for (String zone : zones) {
                try {
                    String body = fetch(route, "https://dns.google/resolve?name="
                        + rev + "." + zone + "&type=A");
                    if (body != null && body.contains("\"data\":\"127.")
                        && !body.contains("\"data\":\"127.255.255.")) {
                        listed++;
                        hits.add(zone);
                    }
                } catch (Exception ignored) {
                }
            }
            c.ok = true;
            if (listed > 0) {
                c.abuser = true;
                c.risk = Math.min(100, 45 + 10 * (listed - 1));
                c.signal("listed on " + listed + " DNSBL zone(s): " + join(hits, ", "));
            } else {
                c.detail = "clean on 7 zones";
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card ipInfo(String ip, IpLookup.Route route) {
        Card c = new Card("ipinfo", "IPinfo (free)");
        try {
            String body = fetch(route, "https://ipinfo.io/"
                + FreeIpApi.urlEncodePath(ip) + "/json");
            if (body == null) throw new Exception("no response");
            c.ok = true;
            c.hostname = json(body, "hostname");
            c.detail = firstNonEmpty(json(body, "org"), "");
            if (jsonBool(body, "anycast")) c.signal("anycast");
            if (jsonBool(body, "bogon")) c.signal("bogon range");
            // Free tier sets no reputation flags (matches reference site).
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static Card torBulk(String ip, IpLookup.Route route) {
        Card c = new Card("tor-db", "Tor exit list");
        try {
            Set<String> exits = torBulkSet(route);
            if (exits == null) throw new Exception("list unavailable");
            c.ok = true;
            String probe = ip.toLowerCase(Locale.US);
            if (probe.startsWith("::ffff:")) probe = probe.substring(7);
            if (exits.contains(probe)) {
                c.tor = true;
                c.risk = 80;
                c.signal("listed Tor exit node (bulk list)");
            } else {
                c.detail = "not a current Tor exit";
            }
        } catch (Exception e) {
            c.error = msg(e);
        }
        return c;
    }

    private static synchronized Set<String> torBulkSet(IpLookup.Route route) throws Exception {
        long now = System.currentTimeMillis();
        if (torBulkCache != null && now - torBulkAtMs < 30L * 60L * 1000L) {
            return torBulkCache;
        }
        String body = route.fetch("https://check.torproject.org/torbulkexitlist");
        if (body == null || body.length() == 0) return torBulkCache;
        Set<String> set = new HashSet<>();
        for (String line : body.split("\n")) {
            String s = line.trim().toLowerCase(Locale.US);
            // Bulk list lines are bare IPs; tolerate "ExitNode <ip>" forms.
            if (s.startsWith("exitnode ")) s = s.substring(9).trim();
            if (s.length() >= 7 && s.indexOf('.') > 0 && s.indexOf(' ') < 0) set.add(s);
        }
        if (!set.isEmpty()) {
            torBulkCache = set;
            torBulkAtMs = now;
        }
        return torBulkCache;
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static String fetch(IpLookup.Route route, String url) throws Exception {
        return route.fetch(url);
    }

    private static String json(String body, String path) {
        return IpGeoApi.jsonPath(body, path);
    }

    private static boolean jsonBool(String body, String path) {
        String v = json(body, path);
        return "true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v);
    }

    private static boolean anyBool(String body, String... paths) {
        for (String p : paths) {
            if (jsonBool(body, p)) return true;
        }
        return false;
    }

    private static String arrayText(String body, String key) {
        if (body == null) return "";
        int at = body.indexOf("\"" + key + "\"");
        if (at < 0) return "";
        int lb = body.indexOf('[', at);
        if (lb < 0) return "";
        int rb = body.indexOf(']', lb);
        if (rb < 0) return "";
        return body.substring(lb + 1, rb).trim();
    }

    private static boolean arrayNonEmpty(String body, String key) {
        String inside = arrayText(body, key);
        return inside.length() > 0 && !"".equals(inside.trim());
    }

    private static boolean hasTag(String tagsInside, String tag) {
        return tagsInside != null && tagsInside.contains("\"" + tag + "\"");
    }

    private static String textAfter(String body, String marker) {
        if (body == null) return "";
        int at = body.indexOf(marker);
        if (at < 0) return "";
        String rest = body.substring(at + marker.length()).trim();
        StringBuilder digits = new StringBuilder();
        for (int i = 0; i < rest.length(); i++) {
            char ch = rest.charAt(i);
            if (Character.isDigit(ch)) digits.append(ch);
            else if (digits.length() > 0) break;
        }
        return digits.toString();
    }

    private static int parseInt(String s) {
        if (s == null) return 0;
        try {
            return Integer.parseInt(s.trim());
        } catch (Exception e) {
            return 0;
        }
    }

    private static String firstNonEmpty(String a, String b) {
        return a != null && a.length() > 0 ? a : (b == null ? "" : b);
    }

    private static String join(List<String> parts, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(parts.get(i));
        }
        return sb.toString();
    }

    private static String msg(Exception e) {
        String m = e.getMessage();
        return m == null ? e.getClass().getSimpleName() : m;
    }

    private static boolean looksLikeIp(String ip) {
        if (ip == null || ip.length() < 2) return false;
        if (ip.indexOf('<') >= 0 || ip.indexOf(' ') >= 0) return false;
        if (ip.startsWith("::")) return ip.indexOf(':') >= 0;
        return ip.indexOf('.') > 0 || ip.indexOf(':') > 0;
    }
}
