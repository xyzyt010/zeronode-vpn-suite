package io.zeronode.vpn;

import android.graphics.Color;
import android.graphics.Typeface;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Concise, accurate in-app reference guide and FAQs. */
final class GuideScreen {
    private GuideScreen() {}

    static View build(final MainActivity a) {
        LinearLayout page = new LinearLayout(a);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setVisibility(View.GONE);
        page.setClickable(true);
        page.setBackgroundColor(0xFF121212);
        int topPad = a.statusBarInsetPx() + a.dp(10);
        page.setPadding(a.dp(16), topPad, a.dp(6), a.dp(16));

        LinearLayout header = new LinearLayout(a);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView back = Icons.of(a, Icons.BACK, 0xFFE8EAED);
        back.setPadding(a.dp(8), a.dp(8), a.dp(8), a.dp(8));
        back.setClickable(true);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { a.closeGuide(); }
        });
        header.addView(back, a.dp(36), a.dp(36));
        ImageView ic = Icons.of(a, Icons.GUIDE, 0xFFE8EAED);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(a.dp(20), a.dp(20));
        ilp.leftMargin = a.dp(4);
        ilp.rightMargin = a.dp(8);
        header.addView(ic, ilp);
        TextView title = new TextView(a);
        title.setText("Guide");
        title.setTextColor(Color.WHITE);
        title.setTextSize(18);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        header.addView(title, vw(), vw());
        LinearLayout.LayoutParams hdrLp = mw();
        hdrLp.rightMargin = a.dp(10);
        page.addView(header, hdrLp);

        SleekScrollView scroller = new SleekScrollView(a);
        scroller.setFillViewport(true);
        LinearLayout body = new LinearLayout(a);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(0, a.dp(8), a.dp(10), a.dp(24));

        addBlock(a, body, "Quick start",
            "1. Pick WireGuard, Outline, or Tor at the top of the VPN card.\n"
                + "2. Add/select a connection (or pick a Tor exit country), then tap Connect.\n"
                + "3. Allow Android's VPN prompt on first connect. The top lock turns green (VPN) or purple (Tor) with a live session timer.\n"
                + "4. Tap Refresh IP on the map to verify your exit IP and fly the pin to your exit city.",
            true);

        addBlock(a, body, "WireGuard",
            "Fast, modern ChaCha20-Poly1305 VPN powered by boringtun.\n\n"
                + "• Import a .conf file, paste profile text, or share/drop a .conf into ZeroNode ([Interface] and [Peer] required).\n"
                + "• Endpoint hostnames resolve before the tunnel rises and the peer IP is excluded from the TUN so handshakes never loop.\n"
                + "• Saved entries automatically tag country, city, and resolved server IPv4/IPv6 (the server's endpoint, not your public exit IP).",
            false);

        addBlock(a, body, "Outline / Shadowsocks",
            "Encrypted SOCKS5 proxy tunnelled through Android's VPN via tun2proxy — useful when WireGuard UDP is blocked.\n\n"
                + "• Accepts ss://, ssconf://, or Outline JSON keys via paste, file import, or drag/drop.\n"
                + "• Force AES-256 (Settings, default ON) rejects weak legacy ciphers and keeps aes-256-gcm and chacha20-ietf-poly1305.\n"
                + "• Outline tunnels IPv4 traffic; use WireGuard with Force VPN when you need full dual-stack IPv6 tunneling.",
            false);

        addBlock(a, body, "Tor & exit countries",
            "Routes selected apps through the built-in official Tor expert bundle (arm64-v8a) over IPv4.\n\n"
                + "• Worldwide (default) connects fastest. Picking a country enforces strict ExitNodes; countries without public exit relays warn first.\n"
                + "• The Entry → Middle → Exit bar tracks real bootstrap %. If direct Tor stalls below 50%, ZeroNode automatically retries once using built-in Snowflake.\n"
                + "• Tor builds multiple streams over time, so different apps or refreshes may show rotated exit relays.",
            false);

        addBlock(a, body, "Tor bridges (Snowflake & obfs4)",
            "Enable in Settings → Tor bridges (or tap Bridges on the Tor tab) when direct Tor relays are censored:\n\n"
                + "• Direct — connects straight to public Tor relays (fastest, easiest to block).\n"
                + "• Snowflake — looks like WebRTC/CDN traffic via built-in lyrebird; works out of the box.\n"
                + "• obfs4 — looks like randomized TLS; uses bundled lines or custom bridges pasted from bridges.torproject.org or Telegram @GetBridgesBot.\n\n"
                + "Reconnect Tor after changing bridge mode.\n"
                + "Manual: https://tb-manual.torproject.org/bridges/",
            false);

        addBlock(a, body, "App protection & Tor isolation",
            "Pick which apps use the VPN or Tor tunnel (Home → App protection, or Settings → Tor app isolation):\n\n"
                + "• Protect all apps (All) — every app goes through the tunnel.\n"
                + "• Turn any app off (Some protected) — switches to an exclusive list; only enabled apps tunnel while others stay direct.\n"
                + "• Protect all off (None) — all apps bypass the tunnel until you re-enable Protect all or individual apps.\n\n"
                + "Browsers appear first, then other apps A–Z. Tap any row to toggle, then reconnect to apply.",
            false);

        addBlock(a, body, "IPv4 / IPv6 & Geo lookup",
            "• Tap the IPv4/IPv6 card to expand full untruncated IPv4 and IPv6 (tap an IP to copy), plus Continent, Country, Region, City, sub-city Area/District, Postal code, Coordinates, Timezone, ISP, Org, ASN, and Source.\n"
                + "• Use Enter any IPv4/IPv6 + Lookup to inspect any address manually.\n"
                + "• Settings → IP lookup switches between Online (ipwho.is → ip-api.com → ipapi.co), Offline (on-device DB-IP Lite City IPv4+IPv6 binary-search index, minimal RAM), and Hybrid (compares on-device and live answers side by side).",
            false);

        addBlock(a, body, "Map, App look & Security",
            "• Map (3D globe / 2D flat): drag to orbit/pan, pinch to zoom. Turn on Settings → Map → Lock map to prevent accidental touches while scrolling (Refresh IP fly-to still works).\n"
                + "• App look: Settings → App look switches launcher name and icon between ZeroNode, Weather, and Garden.\n"
                + "• Force VPN (default ON): traps IPv6 inside the tunnel for IPv4-only WireGuard configs so your real IPv6 cannot leak.\n"
                + "• Force AES-256 (default ON): blocks weak Shadowsocks ciphers.",
            false);

        addBlock(a, body, "ZeroNode servers",
            "Enter a self-hosted ZeroNode server IP or hostname and tap Add (or Refresh) to discover nodes and lease a WireGuard session directly.",
            false);

        addBlock(a, body, "FAQ",
            "Q: Connect does nothing or fails?\n"
                + "A: Select or add a valid WireGuard .conf ([Interface] + [Peer]) or ss:// key first, and accept Android's VPN permission dialog.\n\n"
                + "Q: Tor hangs around 45% or won't finish?\n"
                + "A: Direct relays may be blocked. Wait for automatic Snowflake fallback, or pick Snowflake/obfs4 in Settings → Tor bridges. If restricted to one country, switch back to Worldwide.\n\n"
                + "Q: App protection changes didn't apply?\n"
                + "A: Disconnect and Connect again — Android locks the allowed-app list when building the TUN.\n\n"
                + "Q: Why does IPv6 show Not detected on Tor or Outline?\n"
                + "A: Both Tor and Outline run IPv4-only tunnels by design. WireGuard supports dual-stack IPv4 + IPv6 when provisioned.\n\n"
                + "Q: Launcher icon didn't update immediately?\n"
                + "A: Android launchers cache icon aliases briefly; reopen the app drawer or wait a moment.\n\n"
                + "Q: Are OpenVPN or PPTP supported?\n"
                + "A: Not on Android. Use WireGuard, Outline, or Tor.",
            false);

        scroller.addView(body, mw());
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        slp.topMargin = a.dp(8);
        page.addView(scroller, slp);
        return page;
    }

    private static void addBlock(
        final MainActivity a, LinearLayout body, String title, String text, boolean startOpen
    ) {
        final LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(a.dp(14), a.dp(12), a.dp(14), a.dp(12));
        card.setBackground(a.pressable(0xFF12151A, 0xFF1C212A, a.dp(14), 0x22FFFFFF, a.dp(1)));
        card.setClickable(true);
        card.setFocusable(true);

        LinearLayout headRow = new LinearLayout(a);
        headRow.setOrientation(LinearLayout.HORIZONTAL);
        headRow.setGravity(Gravity.CENTER_VERTICAL);

        final TextView head = new TextView(a);
        head.setText(title);
        head.setTextColor(Color.WHITE);
        head.setTextSize(15);
        head.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        headRow.addView(head, new LinearLayout.LayoutParams(0, vw(), 1f));

        final View chevron = a.slimChevronView();
        chevron.setRotation(startOpen ? 180f : 0f);
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(a.dp(16), a.dp(16));
        clp.leftMargin = a.dp(8);
        headRow.addView(chevron, clp);
        card.addView(headRow, mw());

        final TextView bodyText = new TextView(a);
        bodyText.setText(text);
        bodyText.setTextColor(0xFFB4B8BE);
        bodyText.setTextSize(13);
        bodyText.setLineSpacing(a.dp(2), 1.16f);
        bodyText.setPadding(0, a.dp(8), 0, 0);
        bodyText.setVisibility(startOpen ? View.VISIBLE : View.GONE);
        card.addView(bodyText, mw());

        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                boolean open = bodyText.getVisibility() != View.VISIBLE;
                bodyText.setVisibility(open ? View.VISIBLE : View.GONE);
                chevron.animate().rotation(open ? 180f : 0f).setDuration(150).start();
            }
        });
        LinearLayout.LayoutParams lp = mw();
        lp.topMargin = a.dp(8);
        body.addView(card, lp);
    }

    private static int vw() { return ViewGroup.LayoutParams.WRAP_CONTENT; }

    private static LinearLayout.LayoutParams mw() {
        return new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }
}
