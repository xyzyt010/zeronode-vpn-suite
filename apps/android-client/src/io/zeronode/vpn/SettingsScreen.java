package io.zeronode.vpn;

import android.app.AlertDialog;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Full-screen Settings: appearance + Tor bridges. */
final class SettingsScreen {
    private SettingsScreen() {}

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
            @Override public void onClick(View v) { a.closeSettings(); }
        });
        header.addView(back, a.dp(36), a.dp(36));
        TextView title = new TextView(a);
        title.setText("Settings");
        title.setTextColor(Color.WHITE);
        title.setTextSize(18);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, vw(), 1f);
        tlp.leftMargin = a.dp(8);
        header.addView(title, tlp);
        page.addView(header, mw());

        SleekScrollView scroller = new SleekScrollView(a);
        scroller.setFillViewport(true);
        scroller.setBarEnabled(false);
        LinearLayout body = new LinearLayout(a);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(0, 0, a.dp(10), 0);
        body.setFocusableInTouchMode(true);
        body.setDescendantFocusability(ViewGroup.FOCUS_BEFORE_DESCENDANTS);
        body.addView(appearanceCard(a), mw());
        LinearLayout.LayoutParams mapLp = mw();
        mapLp.topMargin = a.dp(14);
        body.addView(mapCard(a), mapLp);
        LinearLayout.LayoutParams encLp = mw();
        encLp.topMargin = a.dp(14);
        body.addView(encryptionCard(a), encLp);
        LinearLayout.LayoutParams blp = mw();
        blp.topMargin = a.dp(14);
        body.addView(bridgesCard(a), blp);
        LinearLayout.LayoutParams ilp = mw();
        ilp.topMargin = a.dp(14);
        body.addView(ipLookupCard(a), ilp);
        LinearLayout.LayoutParams toriLp = mw();
        toriLp.topMargin = a.dp(14);
        body.addView(torIsolationCard(a), toriLp);
        LinearLayout.LayoutParams glp = mw();
        glp.topMargin = a.dp(14);
        body.addView(guideCard(a), glp);
        LinearLayout.LayoutParams flp = mw();
        flp.topMargin = a.dp(14);
        body.addView(forceVpnCard(a), flp);
        body.addView(versionFooter(a), flp);
        scroller.addView(body, mw());
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        );
        slp.topMargin = a.dp(12);
        page.addView(scroller, slp);
        return page;
    }

    private static View appearanceCard(final MainActivity a) {
        LinearLayout card = section(a);
        card.addView(sectionTitle(a, "App look", 0xFFE8EAED), mw());
        TextView hint = muted(a, "Pick a launcher name and icon.");
        card.addView(hint, mw());

        LinearLayout row = new LinearLayout(a);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, a.dp(10), 0, a.dp(4));
        row.addView(presetTile(a, AppearanceStore.PRESET_DEFAULT, "ZeroNode", R.drawable.ic_alias_zeronode_adaptive),
            new LinearLayout.LayoutParams(0, vw(), 1f));
        LinearLayout.LayoutParams g = new LinearLayout.LayoutParams(0, vw(), 1f);
        g.leftMargin = a.dp(8);
        row.addView(presetTile(a, AppearanceStore.PRESET_WEATHER, "Weather", R.drawable.ic_alias_weather_adaptive), g);
        LinearLayout.LayoutParams g2 = new LinearLayout.LayoutParams(0, vw(), 1f);
        g2.leftMargin = a.dp(8);
        row.addView(presetTile(a, AppearanceStore.PRESET_GARDEN, "Garden", R.drawable.ic_alias_garden), g2);
        card.addView(row, mw());

        return card;
    }

    /** Map behaviour: touch-lock so only automatic fly-to moves the map. */
    private static View mapCard(final MainActivity a) {
        LinearLayout card = section(a);
        card.addView(sectionTitle(a, "Map", 0xFFE8EAED), mw());
        card.addView(muted(a, "Lock the map so only automatic fly-to moves it."), mw());

        final LinearLayout toggle = rowBox(a);
        toggle.setClickable(true);
        toggle.setFocusable(true);
        LinearLayout.LayoutParams tlp = mw();
        tlp.topMargin = a.dp(10);
        LinearLayout texts = new LinearLayout(a);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(a);
        title.setText("Lock map");
        title.setTextColor(Color.WHITE);
        title.setTextSize(15);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        texts.addView(title, mw());
        final TextView sub = new TextView(a);
        sub.setTextColor(0xFF8A9098);
        sub.setTextSize(12);
        texts.addView(sub, mw());
        toggle.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));
        final MainActivity.GreenSwitch sw = new MainActivity.GreenSwitch(a);
        final Runnable refresh = new Runnable() {
            @Override public void run() {
                boolean on = MapSettings.locked(a);
                sw.setOn(on, false);
                sub.setText(on
                    ? "On \u2014 touch pan and pinch zoom are disabled."
                    : "Off \u2014 drag and pinch to explore.");
            }
        };
        sw.setOnToggle(new MainActivity.GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                MapSettings.setLocked(a, on);
                refresh.run();
                a.applyMapLock();
                a.setNotice(on ? "Map locked. Only automatic moves now."
                    : "Map unlocked. Touch pan/zoom on.");
            }
        });
        toggle.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sw.performClick(); }
        });
        toggle.addView(sw, a.dp(42), a.dp(26));
        card.addView(toggle, tlp);
        refresh.run();
        return card;
    }

    private static View presetTile(final MainActivity a, final String preset, String label, int drawable) {
        LinearLayout tile = new LinearLayout(a);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER_HORIZONTAL);
        tile.setPadding(a.dp(8), a.dp(12), a.dp(8), a.dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(14));
        boolean on = preset.equals(AppearanceStore.preset(a));
        bg.setColor(on ? 0xFF102018 : 0xFF14181E);
        bg.setStroke(a.dp(1), on ? 0xFFE8EAED : 0x2AFFFFFF);
        tile.setBackground(bg);
        ImageView icon = new ImageView(a);
        icon.setScaleType(ImageView.ScaleType.CENTER_CROP);
        icon.setImageResource(drawable);
        GradientDrawable clip = new GradientDrawable();
        clip.setCornerRadius(a.dp(14));
        clip.setColor(0xFF1A1D24);
        icon.setBackground(clip);
        if (Build.VERSION.SDK_INT >= 21) icon.setClipToOutline(true);
        tile.addView(icon, a.dp(56), a.dp(56));
        TextView t = new TextView(a);
        t.setText(label);
        t.setTextColor(on ? 0xFFE8EAED : 0xFFE8EAED);
        t.setTextSize(12);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, a.dp(8), 0, 0);
        tile.addView(t, mw());
        tile.setClickable(true);
        tile.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                AppearanceStore.setPreset(a, preset);
                a.refreshChromeTitle();
                a.setNotice("Launcher look: " + label
                    + (AppearanceStore.PRESET_DEFAULT.equals(preset)
                    ? "" : " — may take a moment on the home screen."));
                LinearLayout row = (LinearLayout) v.getParent();
                LinearLayout card = (LinearLayout) row.getParent();
                ViewGroup parent = (ViewGroup) card.getParent();
                int index = parent.indexOfChild(card);
                ViewGroup.LayoutParams params = card.getLayoutParams();
                parent.removeView(card);
                parent.addView(appearanceCard(a), index, params);
            }
        });
        return tile;
    }

    private static View bridgesCard(final MainActivity a) {
        LinearLayout card = section(a);
        card.setId(R.id.settings_bridges);
        LinearLayout head = new LinearLayout(a);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        ImageView tor = Icons.of(a, Icons.TOR, 0xFFC084FC);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(a.dp(20), a.dp(20));
        ilp.rightMargin = a.dp(8);
        head.addView(tor, ilp);
        head.addView(sectionTitle(a, "Tor bridges", 0xFFC084FC), vw(), vw());
        card.addView(head, mw());
        card.addView(muted(a, "Bypass Tor blocks. Snowflake just works; obfs4 uses bundled bridges unless you paste your own."), mw());

        final LinearLayout toggle = rowBox(a);
        toggle.setClickable(true);
        toggle.setFocusable(true);
        LinearLayout.LayoutParams tlp = mw();
        tlp.topMargin = a.dp(10);
        LinearLayout texts = new LinearLayout(a);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView onTitle = new TextView(a);
        onTitle.setText("Use a bridge");
        onTitle.setTextColor(Color.WHITE);
        onTitle.setTextSize(15);
        onTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        texts.addView(onTitle, mw());
        final TextView sub = new TextView(a);
        sub.setText(BridgeStore.summary(a));
        sub.setTextColor(0xFF8A9098);
        sub.setTextSize(12);
        texts.addView(sub, mw());
        toggle.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));
        final MainActivity.GreenSwitch sw = new MainActivity.GreenSwitch(a);
        sw.setOn(BridgeStore.enabled(a), false);
        toggle.addView(sw, a.dp(42), a.dp(26));
        card.addView(toggle, tlp);

        final TextView directLine = muted(a, "Direct — public Tor relays. Some networks block them.");
        LinearLayout.LayoutParams dlp = mw();
        dlp.topMargin = a.dp(8);
        card.addView(directLine, dlp);

        final LinearLayout modes = new LinearLayout(a);
        modes.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams mlp = mw();
        mlp.topMargin = a.dp(8);
        modes.addView(modeChip(a, BridgeStore.MODE_SNOWFLAKE, "Snowflake"),
            new LinearLayout.LayoutParams(0, a.dp(38), 1f));
        LinearLayout.LayoutParams m1 = new LinearLayout.LayoutParams(0, a.dp(38), 1f);
        m1.leftMargin = a.dp(6);
        modes.addView(modeChip(a, BridgeStore.MODE_OBFS4, "obfs4"), m1);
        card.addView(modes, mlp);

        final TextView blurb = muted(a, BridgeStore.maskBlurb(BridgeStore.mode(a)));
        blurb.setMinLines(2);
        blurb.setTextColor(0xFFC4C8CE);
        LinearLayout.LayoutParams blp = mw();
        blp.topMargin = a.dp(8);
        card.addView(blurb, blp);

        final EditText custom = new EditText(a);
        custom.setHint("Optional obfs4 overrides, one complete bridge per line");
        custom.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
            | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        custom.setHintTextColor(0xFF6B7178);
        custom.setTextColor(0xFFDDDDDD);
        custom.setTextSize(12);
        custom.setTypeface(Typeface.MONOSPACE);
        custom.setMinLines(3);
        custom.setGravity(Gravity.TOP | Gravity.START);
        custom.setBackground(inputBg(a));
        custom.setPadding(a.dp(10), a.dp(8), a.dp(10), a.dp(8));
        custom.setText(BridgeStore.customLines(a));

        final LinearLayout obfs4Box = new LinearLayout(a);
        obfs4Box.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams clp = mw();
        clp.topMargin = a.dp(10);
        obfs4Box.addView(custom, clp);

        final Runnable refresh = new Runnable() {
            @Override public void run() {
                boolean on = BridgeStore.enabled(a);
                boolean obfs4 = BridgeStore.MODE_OBFS4.equals(BridgeStore.mode(a));
                sub.setText(BridgeStore.summary(a));
                sw.setOn(on, false);
                directLine.setVisibility(on ? View.GONE : View.VISIBLE);
                modes.setVisibility(on ? View.VISIBLE : View.GONE);
                blurb.setVisibility(on ? View.VISIBLE : View.GONE);
                if (on) blurb.setText(BridgeStore.maskBlurb(BridgeStore.mode(a)));
                obfs4Box.setVisibility(on && obfs4 ? View.VISIBLE : View.GONE);
                for (int i = 0; i < modes.getChildCount(); i++) {
                    TextView chip = (TextView) modes.getChildAt(i);
                    styleModeChip(a, chip, (String) chip.getTag());
                }
            }
        };
        sw.setOnToggle(new MainActivity.GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                BridgeStore.setMode(a, on ? BridgeStore.MODE_SNOWFLAKE : BridgeStore.MODE_OFF);
                refresh.run();
                a.setNotice("Bridge selection saved. Reconnect Tor to apply.");
            }
        });
        toggle.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sw.performClick(); }
        });
        for (int i = 0; i < modes.getChildCount(); i++) {
            final TextView chip = (TextView) modes.getChildAt(i);
            chip.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    BridgeStore.setMode(a, (String) chip.getTag());
                    refresh.run();
                    a.setNotice("Bridge selection saved. Reconnect Tor to apply.");
                }
            });
        }

        LinearLayout.LayoutParams saveLp = mw(a.dp(42));
        saveLp.topMargin = a.dp(8);
        obfs4Box.addView(smallBtn(a, "Save custom bridges", new View.OnClickListener() {
            @Override public void onClick(View v) {
                try {
                    BridgeStore.setCustomLines(a, custom.getText().toString());
                    custom.setError(null);
                    refresh.run();
                    a.setNotice("obfs4 bridges saved. Reconnect Tor to apply.");
                } catch (IllegalArgumentException e) {
                    custom.setError(e.getMessage());
                }
            }
        }), saveLp);

        obfs4Box.addView(linkRow(a, "Get obfs4 bridges", "Telegram Tor bot: send /obfs4, paste the lines above. Blank = bundled bridges."), mw());
        obfs4Box.addView(linkBtn(a, "Telegram · @GetBridgesBot", BridgeStore.TELEGRAM_BOT), mw());
        card.addView(obfs4Box, mw());
        refresh.run();
        return card;
    }

    private static View modeChip(final MainActivity a, final String mode, String label) {
        TextView t = new TextView(a);
        t.setText(label);
        t.setGravity(Gravity.CENTER);
        t.setTextSize(13);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setTag(mode);
        t.setClickable(true);
        styleModeChip(a, t, mode);
        return t;
    }

    private static void styleModeChip(MainActivity a, TextView t, String mode) {
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(10));
        boolean on = mode.equals(BridgeStore.mode(a));
        t.setSelected(on);
        if (on) {
            bg.setColor(BridgeStore.MODE_OFF.equals(mode) ? 0xFFE8EAED : 0xFFA855F7);
            t.setTextColor(BridgeStore.MODE_OFF.equals(mode) ? Color.BLACK : Color.WHITE);
        } else {
            bg.setColor(0xFF1E2128);
            t.setTextColor(0xFFDDDDDD);
        }
        t.setBackground(bg);
    }

/**
     * IP lookup card. Mirrors the desktop client: a DB-IP CSV carrying both
     * IPv4 and IPv6. Off / Offline-only / Hybrid (compare) modes, a real
     * progress bar, and a storage disclaimer before the download.
     */
    private static View ipLookupCard(final MainActivity a) {
        LinearLayout card = section(a);
        card.addView(sectionTitle(a, "IP lookup", 0xFFE8EAED), mw());
        card.addView(muted(a, "Offline: DB-IP Lite City (one file, IPv4 + IPv6) + downloaded intel feeds. Online: merged geo from ipwho.is, ip-api, ipapi.co, IPLocate, IPinfo & FreeIPAPI, plus a parallel reputation fan-out (ProxyCheck, Shodan, DNSBLs, Tor exit list\u2026)."), mw());

        final LinearLayout modes = new LinearLayout(a);
        modes.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams mlp = mw();
        mlp.topMargin = a.dp(10);
        final TextView onlineChip = ipChip(a, "Online");
        final TextView offlineChip = ipChip(a, "Offline");
        final TextView hybridChip = ipChip(a, "Hybrid");
        modes.addView(onlineChip, new LinearLayout.LayoutParams(0, a.dp(38), 1f));
        LinearLayout.LayoutParams m1 = new LinearLayout.LayoutParams(0, a.dp(38), 1f);
        m1.leftMargin = a.dp(6);
        modes.addView(offlineChip, m1);
        LinearLayout.LayoutParams m2 = new LinearLayout.LayoutParams(0, a.dp(38), 1f);
        m2.leftMargin = a.dp(6);
        modes.addView(hybridChip, m2);
        card.addView(modes, mlp);

        final TextView status = muted(a, "");
        LinearLayout.LayoutParams slp = mw();
        slp.topMargin = a.dp(6);
        card.addView(status, slp);

        final TextView disk = muted(a, "");
        disk.setTextColor(0xFFC4C8CE);
        LinearLayout.LayoutParams dlp = mw();
        dlp.topMargin = a.dp(4);
        card.addView(disk, dlp);

        final TextView src = muted(a, "Source: download.db-ip.com \u00b7 dbip-city-lite-YYYY-MM.csv.gz (single file: IPv4 + IPv6 sections) + check.torproject.org/torbulkexitlist + IPsum");
        src.setTextColor(0xFF8A9098);
        LinearLayout.LayoutParams srclp = mw();
        srclp.topMargin = a.dp(2);
        card.addView(src, srclp);

        final android.widget.ProgressBar bar = new android.widget.ProgressBar(
            a, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(1000);
        bar.setVisibility(View.GONE);
        LinearLayout.LayoutParams blp = mw(a.dp(6));
        blp.topMargin = a.dp(8);
        card.addView(bar, blp);
        final TextView pct = muted(a, "");
        pct.setVisibility(View.GONE);
        card.addView(pct, mw());

        final TextView downloadBtn = smallBtn(a, "Download", null);
        final TextView deleteBtn = smallBtn(a, "Delete", null);

        final Runnable refresh = new Runnable() {
            @Override public void run() {
                String m = OfflineIpDb.mode(a);
                boolean has = OfflineIpDb.hasDatabase(a);
                styleIpChip(a, onlineChip, OfflineIpDb.MODE_ONLINE.equals(m));
                styleIpChip(a, offlineChip, OfflineIpDb.MODE_OFFLINE.equals(m));
                styleIpChip(a, hybridChip, OfflineIpDb.MODE_HYBRID.equals(m));
                status.setText(offlineDbStatus(a));
                downloadBtn.setText(has ? "Update" : "Download");
                deleteBtn.setVisibility(has ? View.VISIBLE : View.GONE);
                disk.setText(has
                    ? "On-device size: " + OfflineIpDb.databaseSizeText(a)
                      + ". Delete any time; it is never re-downloaded unless you ask."
                    : "Storage: one ~85 MB download unpacks to ~670 MB on disk (CSV lines + indexes + intel feeds). Nothing is kept until you tap Download.");
            }
        };
        View.OnClickListener modeClick = new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (v == onlineChip) {
                    OfflineIpDb.setMode(a, OfflineIpDb.MODE_ONLINE);
                } else if (v == offlineChip) {
                    OfflineIpDb.setMode(a, OfflineIpDb.MODE_OFFLINE);
                } else {
                    OfflineIpDb.setMode(a, OfflineIpDb.MODE_HYBRID);
                }
                if (!OfflineIpDb.hasDatabase(a) && OfflineIpDb.enabled(a)) {
                    a.setNotice("Mode saved. Download the database to use it.");
                } else {
                    a.setNotice("IP lookup: " + OfflineIpDb.modeLabel(a));
                }
                refresh.run();
            }
        };
        onlineChip.setOnClickListener(modeClick);
        offlineChip.setOnClickListener(modeClick);
        hybridChip.setOnClickListener(modeClick);

        downloadBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                final View busy = v;
                busy.setEnabled(false);
                bar.setProgress(0);
                bar.setVisibility(View.VISIBLE);
                pct.setVisibility(View.VISIBLE);
                pct.setText("Starting\u2026");
                final OfflineIpDb.ProgressListener pl = new OfflineIpDb.ProgressListener() {
                    @Override public void onProgress(final long read, final long total) {
                        a.runOnUiThread(new Runnable() {
                            @Override public void run() {
                                if (total > 0) {
                                    int permille = (int) Math.min(1000L, read * 1000L / total);
                                    bar.setProgress(permille);
                                    pct.setText((permille / 10) + "%  \u00b7  "
                                        + OfflineIpDb.formatBytes(read) + " / "
                                        + OfflineIpDb.formatBytes(total));
                                } else {
                                    pct.setText("Downloading\u2026 " + OfflineIpDb.formatBytes(read));
                                }
                            }
                        });
                    }
                };
                new Thread(new Runnable() {
                    @Override public void run() {
                        final boolean ok = OfflineIpDb.downloadOrUpdate(a, null, pl);
                        a.runOnUiThread(new Runnable() {
                            @Override public void run() {
                                busy.setEnabled(true);
                                bar.setVisibility(View.GONE);
                                pct.setVisibility(View.GONE);
                                if (ok && !OfflineIpDb.enabled(a)) {
                                    OfflineIpDb.setMode(a, OfflineIpDb.MODE_OFFLINE);
                                }
                                refresh.run();
                                a.setNotice(ok
                                    ? "Offline IP database installed."
                                    : "Download failed \u2014 check your connection.");
                            }
                        });
                    }
                }, "zn-ipdb-download").start();
            }
        });

        deleteBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                OfflineIpDb.deleteDatabase(a);
                refresh.run();
                a.setNotice("Offline IP database deleted. Online APIs will be used.");
            }
        });

        LinearLayout actions = new LinearLayout(a);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams alp = mw();
        alp.topMargin = a.dp(6);
        actions.addView(downloadBtn, new LinearLayout.LayoutParams(0, a.dp(42), 1f));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(0, a.dp(42), 1f);
        clp.leftMargin = a.dp(8);
        actions.addView(deleteBtn, clp);
        card.addView(actions, alp);
        refresh.run();
        return card;
    }

    private static TextView ipChip(MainActivity a, String label) {
        TextView t = new TextView(a);
        t.setText(label);
        t.setGravity(Gravity.CENTER);
        t.setTextSize(13);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setClickable(true);
        t.setFocusable(true);
        return t;
    }

    private static void styleIpChip(MainActivity a, TextView t, boolean on) {
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(10));
        if (on) {
            bg.setColor(0xFFA855F7);
            t.setTextColor(Color.WHITE);
        } else {
            bg.setColor(0xFF1E2128);
            t.setTextColor(0xFFDDDDDD);
        }
        t.setBackground(bg);
    }

    private static String offlineDbStatus(MainActivity a) {
        String mode = OfflineIpDb.modeLabel(a);
        if (!OfflineIpDb.hasDatabase(a)) {
            return "Mode: " + mode + " \u00b7 database not downloaded.";
        }
        String version = OfflineIpDb.version(a);
        return "Mode: " + mode + " \u00b7 installed \u00b7 " + OfflineIpDb.databaseSizeText(a)
            + (version.length() > 0 ? " \u00b7 " + version : "");
    }

    /**
     * Explains Tor app isolation and shows how many apps are routed through
     * the tunnel (the per-app split also used by WireGuard/Outline).
     */
    private static View torIsolationCard(final MainActivity a) {
        LinearLayout card = section(a);
        LinearLayout head = new LinearLayout(a);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        ImageView ic = Icons.of(a, Icons.TOR, 0xFFC084FC);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(a.dp(20), a.dp(20));
        ilp.rightMargin = a.dp(8);
        head.addView(ic, ilp);
        head.addView(sectionTitle(a, "Tor app isolation", 0xFFC084FC),
            new LinearLayout.LayoutParams(0, vw(), 1f));
        card.addView(head, mw());
        card.addView(muted(a, "When Tor is connected, the apps you choose here are routed through the Tor circuit; every other app keeps using the direct network. The same per-app list drives WireGuard and Outline too."), mw());
        final TextView sub = muted(a, AppSplitStore.summaryLabel(a));
        sub.setTextColor(0xFFC4C8CE);
        LinearLayout.LayoutParams slp = mw();
        slp.topMargin = a.dp(6);
        card.addView(sub, slp);
        card.setClickable(true);
        card.setFocusable(true);
        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { a.openAppProtect(); }
        });
        return card;
    }

    private static View guideCard(final MainActivity a) {
        LinearLayout card = section(a);
        LinearLayout row = new LinearLayout(a);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        ImageView ic = Icons.of(a, Icons.GUIDE, 0xFFE8EAED);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(a.dp(20), a.dp(20));
        ilp.rightMargin = a.dp(10);
        row.addView(ic, ilp);
        LinearLayout texts = new LinearLayout(a);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(a);
        t.setText("User guide");
        t.setTextColor(Color.WHITE);
        t.setTextSize(15);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        texts.addView(t, mw());
        texts.addView(muted(a, "Protocols, bridges, app protection, FAQs."), mw());
        row.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));
        card.addView(row, mw());
        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { a.openGuide(); }
        });
        return card;
    }

    private static View forceVpnCard(final MainActivity a) {
        LinearLayout card = section(a);
        LinearLayout head = new LinearLayout(a);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        ImageView lock = Icons.of(a, Icons.LOCK, 0xFFE8EAED);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(a.dp(20), a.dp(20));
        ilp.rightMargin = a.dp(8);
        head.addView(lock, ilp);
        head.addView(sectionTitle(a, "Force VPN", 0xFFE8EAED),
            new LinearLayout.LayoutParams(0, vw(), 1f));
        ImageView info = Icons.of(a, Icons.INFO, 0xFF9AA0A8);
        info.setPadding(a.dp(8), a.dp(8), a.dp(8), a.dp(8));
        info.setClickable(true);
        info.setFocusable(true);
        info.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showForceVpnInfo(a); }
        });
        head.addView(info, a.dp(36), a.dp(36));
        card.addView(head, mw());
        card.addView(muted(a, "IPv4 + IPv6 through the tunnel — IPv6 can't leak. (WireGuard; Outline is IPv4-only.)"), mw());

        final LinearLayout toggle = rowBox(a);
        toggle.setClickable(true);
        toggle.setFocusable(true);
        LinearLayout.LayoutParams tlp = mw();
        tlp.topMargin = a.dp(10);
        LinearLayout texts = new LinearLayout(a);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView onTitle = new TextView(a);
        onTitle.setText("Force VPN");
        onTitle.setTextColor(Color.WHITE);
        onTitle.setTextSize(15);
        onTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        texts.addView(onTitle, mw());
        final TextView sub = new TextView(a);
        sub.setTextColor(0xFF8A9098);
        sub.setTextSize(12);
        texts.addView(sub, mw());
        toggle.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));
        final MainActivity.GreenSwitch sw = new MainActivity.GreenSwitch(a);
        final Runnable refresh = new Runnable() {
            @Override public void run() {
                boolean on = ForceVpnStore.enabled(a);
                sw.setOn(on, false);
                sub.setText(on ? "On — IPv4 + IPv6 through the tunnel."
                    : "Off — IPv6 may bypass the VPN.");
            }
        };
        sw.setOnToggle(new MainActivity.GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                ForceVpnStore.setEnabled(a, on);
                refresh.run();
                a.setNotice(on ? "Force VPN on. Reconnect to apply."
                    : "Force VPN off. Reconnect to apply.");
            }
        });
        toggle.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sw.performClick(); }
        });
        toggle.addView(sw, a.dp(42), a.dp(26));
        card.addView(toggle, tlp);
        refresh.run();
        return card;
    }

    private static View encryptionCard(final MainActivity a) {
        LinearLayout card = section(a);
        LinearLayout head = new LinearLayout(a);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        ImageView icon = Icons.of(a, Icons.LOCK, 0xFFE8EAED);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(a.dp(20), a.dp(20));
        ilp.rightMargin = a.dp(8);
        head.addView(icon, ilp);
        head.addView(sectionTitle(a, "Encryption", 0xFFE8EAED),
            new LinearLayout.LayoutParams(0, vw(), 1f));
        ImageView info = Icons.of(a, Icons.INFO, 0xFF9AA0A8);
        info.setPadding(a.dp(8), a.dp(8), a.dp(8), a.dp(8));
        info.setClickable(true);
        info.setFocusable(true);
        info.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showEncryptionInfo(a); }
        });
        head.addView(info, a.dp(36), a.dp(36));
        card.addView(head, mw());
        card.addView(muted(a, "Blocks weak Outline ciphers. Tor's exit hop needs the server-side connection."), mw());

        final LinearLayout toggle = rowBox(a);
        toggle.setClickable(true);
        toggle.setFocusable(true);
        LinearLayout.LayoutParams tlp = mw();
        tlp.topMargin = a.dp(10);
        LinearLayout texts = new LinearLayout(a);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView onTitle = new TextView(a);
        onTitle.setText("Force AES-256");
        onTitle.setTextColor(Color.WHITE);
        onTitle.setTextSize(15);
        onTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        texts.addView(onTitle, mw());
        final TextView sub = new TextView(a);
        sub.setTextColor(0xFF8A9098);
        sub.setTextSize(12);
        texts.addView(sub, mw());
        toggle.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));
        final MainActivity.GreenSwitch sw = new MainActivity.GreenSwitch(a);
        final Runnable refresh = new Runnable() {
            @Override public void run() {
                boolean on = AesSettings.enabled(a);
                sw.setOn(on, false);
                sub.setText(on
                    ? "On \u2014 AES-256-class enforced; weak ciphers are blocked."
                    : "Off \u2014 any configured cipher is allowed.");
            }
        };
        sw.setOnToggle(new MainActivity.GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                AesSettings.setEnabled(a, on);
                refresh.run();
                a.refreshConnectionBadge();
                a.setNotice(on ? "AES-256 enforced. Weak ciphers will be blocked."
                    : "AES-256 enforcement off. Reconnect to apply.");
            }
        });
        toggle.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sw.performClick(); }
        });
        toggle.addView(sw, a.dp(42), a.dp(26));
        card.addView(toggle, tlp);

        // What actually protects each connection.
        card.addView(muted(a, "WireGuard — ChaCha20-Poly1305."), mw());
        card.addView(muted(a, "Outline — aes-256-gcm enforced."), mw());
        card.addView(muted(a, "Tor — relay hop encrypted; exit hop = server."), mw());
        refresh.run();
        return card;
    }

    private static void showEncryptionInfo(final MainActivity a) {
        TextView msg = new TextView(a);
        msg.setText("ON (default): weak Outline/Shadowsocks ciphers are refused. "
            + "Use aes-256-gcm or chacha20-ietf-poly1305."
            + "\n\nWireGuard: already encrypted (ChaCha20-Poly1305) — unchanged."
            + "\n\nTor: encrypted to the network already; the AES-256 exit hop is the Zeronode server connection."
            + "\n\nTurn OFF only for legacy ciphers. Reconnect after changing.");
        msg.setTextColor(0xFFE8EAED);
        msg.setTextSize(16);
        msg.setLineSpacing(0, 1.3f);
        int p = a.dp(4);
        msg.setPadding(p, p, p, p);
        new AlertDialog.Builder(a)
            .setTitle("Force AES-256")
            .setView(msg)
            .setPositiveButton("Got it", null)
            .show();
    }

    private static void showForceVpnInfo(final MainActivity a) {
        TextView msg = new TextView(a);
        msg.setText("ON (default): IPv4 and IPv6 both go through the tunnel, so your real IPv6 can't leak around it."
            + "\n\nWhy: some VPNs only move IPv4, leaving your IPv6 visible."
            + "\n\nWireGuard: full effect. Outline: IPv4 only."
            + "\n\nTurn OFF only for IPv6-only networks. Reconnect after changing.");
        msg.setTextColor(0xFFE8EAED);
        msg.setTextSize(16);
        msg.setLineSpacing(0, 1.3f);
        int p = a.dp(4);
        msg.setPadding(p, p, p, p);
        new AlertDialog.Builder(a)
            .setTitle("Force VPN")
            .setView(msg)
            .setPositiveButton("Got it", null)
            .show();
    }

    private static View linkRow(MainActivity a, String title, String body) {
        LinearLayout col = new LinearLayout(a);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(0, a.dp(10), 0, 0);
        TextView t = new TextView(a);
        t.setText(title);
        t.setTextColor(Color.WHITE);
        t.setTextSize(13);
        col.addView(t, mw());
        col.addView(muted(a, body), mw());
        return col;
    }

    private static View linkBtn(final MainActivity a, String label, final String url) {
        TextView t = new TextView(a);
        t.setText(label);
        t.setTextColor(0xFF7DD3FC);
        t.setTextSize(13);
        t.setPadding(0, a.dp(8), 0, a.dp(4));
        t.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { a.openExternalUrl(url); }
        });
        return t;
    }

    private static LinearLayout section(MainActivity a) {
        LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(a.dp(14), a.dp(14), a.dp(14), a.dp(14));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(16));
        bg.setColor(0xFF12151A);
        bg.setStroke(a.dp(1), 0x22FFFFFF);
        card.setBackground(bg);
        return card;
    }

    private static LinearLayout rowBox(MainActivity a) {
        LinearLayout row = new LinearLayout(a);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(a.dp(12), a.dp(12), a.dp(12), a.dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(14));
        bg.setColor(0xFF14181E);
        bg.setStroke(a.dp(1), 0x2AFFFFFF);
        row.setBackground(bg);
        return row;
    }

    private static TextView sectionTitle(MainActivity a, String s, int color) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextColor(color);
        t.setTextSize(14);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setLetterSpacing(0.04f);
        return t;
    }

    private static TextView muted(MainActivity a, String s) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextColor(0xFF8A9098);
        t.setTextSize(12);
        t.setPadding(0, a.dp(4), 0, 0);
        t.setLineSpacing(0, 1.15f);
        return t;
    }

    /** Build stamp so it is always obvious which APK is running. */
    private static TextView versionFooter(MainActivity a) {
        TextView t = new TextView(a);
        t.setText(a.getString(R.string.app_version) + " · arm64-v8a");
        t.setTextColor(0xFF565C64);
        t.setTextSize(11);
        t.setTypeface(Typeface.MONOSPACE);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, a.dp(10), 0, a.dp(4));
        return t;
    }

    private static TextView smallBtn(MainActivity a, String label, View.OnClickListener l) {
        TextView t = new TextView(a);
        t.setText(label);
        t.setGravity(Gravity.CENTER);
        t.setTextColor(Color.BLACK);
        t.setTextSize(13);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(10));
        bg.setColor(0xFFE8EDF2);
        t.setBackground(bg);
        t.setClickable(true);
        t.setOnClickListener(l);
        return t;
    }

    private static GradientDrawable inputBg(MainActivity a) {
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(a.dp(10));
        bg.setColor(0xFF1A1D24);
        bg.setStroke(a.dp(1), 0x22FFFFFF);
        return bg;
    }

    private static int vw() { return ViewGroup.LayoutParams.WRAP_CONTENT; }

    private static LinearLayout.LayoutParams mw() {
        return new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private static LinearLayout.LayoutParams mw(int h) {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, h);
    }
}
