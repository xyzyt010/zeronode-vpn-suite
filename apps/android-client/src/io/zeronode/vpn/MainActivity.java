package io.zeronode.vpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentCallbacks2;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;

import android.animation.ValueAnimator;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.text.TextUtils;
import android.util.Log;
import android.util.TypedValue;
import android.view.DragAndDropPermissions;
import android.view.DragEvent;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupWindow;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import io.zeronode.vpn.globe.GlobeView;

/**
 * Vertical mobile shell — Java UI + Rust native core.
 * Globe matches Windows (dark sphere + green borders). Tor keeps SOCKS across
 * VpnService re-attach. Profiles: import / drag-drop / scrollable / auth popup.
 */
public final class MainActivity extends Activity {
    private static final int VPN_REQUEST_CODE = 4207;
    private static final int IMPORT_REQUEST_CODE = 4208;
    private static final int STATUS_INTERVAL_MS = 5_000;
    private static final int PROGRESS_INTERVAL_MS = 250;
    private static final int PROGRESS_IDLE_INTERVAL_MS = 900;
    private static final String PREFS = "zeronode_profiles";

    private static final String[] PROTOCOLS = {
        "Tor", "WireGuard", "Outline"
    };
    private static final int[] PROTOCOL_ICONS = {
        Icons.TOR, Icons.WIREGUARD, Icons.OUTLINE
    };
    private static final int PROTO_TOR = 0;
    private static final int PROTO_WIREGUARD = 1;
    private static final int PROTO_OUTLINE = 2;

    private final Handler handler = new Handler(Looper.getMainLooper());

    private TextView connectionPill;
    private TextView statusBanner;
    private TextView noticeText;
    private TextView progressLabel;
    private TextView progressPercent;
    private CyberProgressBar progressBar;
    private EditText hostInput;
    private EditText profileInput;
    private LinearLayout serverListContainer;
    private View dropOverlay;
    private TextView dropOverlayTitle;
    private TextView dropOverlayHint;
    private final AtomicInteger ipRefreshGen = new AtomicInteger(0);
    private FrameLayout rootFrame;
    private LinearLayout protocolBody;
    private GlobeView globeView;
    private Button primaryConnectBtn;
    private final List<View> protocolTabs = new ArrayList<>();
    private final List<TextView> protocolTabLabels = new ArrayList<>();
    private final List<ImageView> protocolTabIcons = new ArrayList<>();
    /** Session clock colour (white-grey), shown beneath the lock. */
    private static final int TIMER_COLOR = 0xFFC9CDD3;
    private static final int MUTED_RED = 0xFFFF5B5B;
    private static final int MUTED_GREEN = 0xFF3EE07F;
    private static final int MUTED_PURPLE = 0xFFC77DFF;
    private AnimatedLockView lockIcon;
    private TextView lockStateView;
    private LinearLayout pinDetailsCard;
    private boolean pinDetailsExpanded;
    private boolean torExitNoteArmed;
    private boolean refreshIpLoading;
    private final Runnable torExitNoteHide = new Runnable() {
        @Override public void run() {
            // Keep torExitNoteArmed latched so polls do not re-show the note
            // during the same Tor connection; reset happens on disconnect.
            if (torExitNote != null) torExitNote.setVisibility(View.GONE);
        }
    };
    private View torCountryChevron;
    private PopupWindow torCountryPopup;
    private LinearLayout lockBadge;
    private View lockStrip;
    private FrameLayout globeWrap;
    private SleekScrollView homeScroller;
    private LinearLayout mainScrollRoot;
    private View homeProtocolCard;
    private View homeAppSelectionCard;
    private ValueAnimator lockPulse;
    private int lockGlyphColor;
    private boolean lockGlyphLocked;
    private int torBodyHeightPx;
    private final AtomicInteger ipTypeGen = new AtomicInteger(0);
    private final AtomicInteger ipV6TypeGen = new AtomicInteger(0);
    private final AtomicInteger torIpTypeGen = new AtomicInteger(0);
    private int lastTorBootPct = -1;
    private TorLayersView torLayersOverlay;
    private boolean torLayersFaded;
    private View settingsPage;
    private View guidePage;
    private View onboardingPage;
    private TextView profileDropdownLabel;
    private TextView profileDropdownSub;
    private View profileDropdownSubRow;
    private TextView profileDropdownIp;
    private View profileDropdownSpin;
    private View profileDropdownRow;
    private View dropdownChevron;
    private PopupWindow profileMenuWindow;
    private View profileMenuAnchor;
    private boolean profileMenuOpenedDown = true;
    private EditText addDialogContent;
    private View refreshIpChip;
    private TextView refreshIpLabel;
    private View refreshIpSpin;
    private View progressCard;
    private TextView appSplitSummary;
    private GreenSwitch allAppsSwitch;
    private View appProtectPage;
    private LinearLayout appProtectList;
    private GreenSwitch protectAllSwitch;
    private TextView protectAllSub;
    private final Set<String> locatingProfileIds = new HashSet<String>();
    private final Set<String> attemptedProfileIds = new HashSet<String>();
    private final Set<String> deletingProfileIds = new HashSet<String>();
    private final AtomicInteger connectionGeneration = new AtomicInteger();
    private static final Object TOR_LIFECYCLE_LOCK = new Object();
    private boolean disconnecting;
    private boolean reconnectTorAfterStop;
    private TextView torCountryLabel;
    private View torCountryIcon;
    private TextView countryWarning;
    private boolean progressHideArmed;
    private final Runnable hideProgressAfterSuccess = new Runnable() {
        @Override
        public void run() {
            progressHideArmed = false;
            if (progressCard == null) return;
            if (displayProgress >= 0.995f
                && (vpnActive || "connected".equals(activePhase))) {
                progressCard.animate().alpha(0f).setDuration(280)
                    .withEndAction(new Runnable() {
                        @Override public void run() {
                            if (progressCard != null) progressCard.setVisibility(View.GONE);
                        }
                    }).start();
            }
        }
    };

    private int protocolIndex = 0;
    private List<ServerInfo> servers = new ArrayList<>();
    private String activeServerId;
    private String activePhase = "disconnected";
    private String publicIp = "—";
    private String publicIpV6 = "";
    private String publicCountry = "";
    private String publicCountryCode = "";
    private String publicIsp = "";
    private String publicCity = "";
    private IpLookup.Details deviceV4Details;
    private IpLookup.Details deviceV6Details;
    private TextView torExitNote;
    private TextView deviceV4View;
    private TextView deviceV6View;
    private LinearLayout deviceV6Row;
    private View ipChevron;
    private LinearLayout ipCardExpanded;
    private boolean ipExpanded;
    private EditText ipSearchInput;
    private LinearLayout searchResultBox;
    private PendingVpn pendingVpn;
    private boolean torSocksUp;
    private boolean vpnActive;
    private boolean connecting;
    private int torSocksPort;
    private float displayProgress;
    private float targetProgress;
    private String importTarget = "wg";
    private String selectedProfileId = "";
    private String currentProfileKind = ProfileStore.KIND_WG;
    private boolean stateReceiverRegistered;
    private TextView connectionTimerView;

    /** Persisted start instant of the current session (epoch ms, 0 = not connected). */
    private static final String KEY_CONNECTED_AT = "session_connected_at";

    /** One-second tick for the connected-time readout. */
    private final Runnable connectionTimerTick = new Runnable() {
        @Override
        public void run() {
            renderConnectionTimer();
            handler.postDelayed(this, 1000L);
        }
    };

    private final BroadcastReceiver vpnStateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null) return;
            String state = intent.getStringExtra(ZeroNodeVpnService.EXTRA_STATE);
            String message = intent.getStringExtra(ZeroNodeVpnService.EXTRA_MESSAGE);
            applyExternalVpnState(state, message);
        }
    };

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        applyEdgeToEdge();
        // Read the saved tab BEFORE buildLayout (buildProtocolCard selects and
        // persists immediately, which used to clobber the saved choice to 0).
        protocolIndex = readSavedProtocolIndex();
        // Paint the first frame immediately — no JNI, discovery, or IP on this path
        setContentView(buildLayout());
        IconChanger.apply(this, AppearanceStore.preset(this));
        if (!OnboardingScreen.isDone(this) && onboardingPage != null) {
            onboardingPage.setVisibility(View.VISIBLE);
        }
        restoreSavedProtocol();
        restorePendingVpnIfAny();
        handleIncomingShare(getIntent());
        if (rootFrame != null) {
            rootFrame.post(new Runnable() {
                @Override
                public void run() {
                    scheduleStatusPoll();
                    scheduleProgressPoll();
                    syncFromService();
                    handler.postDelayed(new Runnable() {
                        @Override
                        public void run() {
                            NativeBridge.ensureProtectBridge();
                            runDiscovery(false);
                            refreshPublicIp(true);
                            AppCatalog.load(MainActivity.this, null);
                        }
                    }, 48);
                }
            });
        }
        // Tor bundle is extracted LAZILY on first Tor connect (see
        // connectTorFull), not eagerly on launch. The old thread here wrote
        // ~24 MB of geoip/PT files on every cold start even for users who
        // never tap Tor, cost disk/RAM and startup time for zero benefit.
        // Lazy extraction keeps idle <50 MB and lets non-Tor users never
        // pay the extract cost.
        // IP details always come from the live geo API (see IpGeoApi) — the app
        // never resolves an address against an on-device database.
    }

    /** Transparent status/nav bars so the globe is seamless (no top black bar). */
    private void applyEdgeToEdge() {
        Window w = getWindow();
        if (w == null) return;
        w.clearFlags(WindowManager.LayoutParams.FLAG_TRANSLUCENT_STATUS);
        w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        w.setStatusBarColor(Color.TRANSPARENT);
        w.setNavigationBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT >= 29) {
            w.setStatusBarContrastEnforced(false);
            w.setNavigationBarContrastEnforced(false);
        }
        // Prefer the panel's peak refresh rate (90/120/144 Hz) — default can stick at 60
        if (Build.VERSION.SDK_INT >= 23) {
            try {
                android.view.Display display = w.getWindowManager().getDefaultDisplay();
                if (display != null) {
                    float maxHz = display.getRefreshRate();
                    if (Build.VERSION.SDK_INT >= 30) {
                        android.view.Display.Mode[] modes = display.getSupportedModes();
                        android.view.Display.Mode best = display.getMode();
                        if (modes != null) {
                            for (android.view.Display.Mode m : modes) {
                                if (m.getRefreshRate() > maxHz
                                    && m.getPhysicalWidth() >= best.getPhysicalWidth()) {
                                    maxHz = m.getRefreshRate();
                                    best = m;
                                }
                            }
                            WindowManager.LayoutParams lp = w.getAttributes();
                            lp.preferredDisplayModeId = best.getModeId();
                            lp.preferredRefreshRate = maxHz;
                            w.setAttributes(lp);
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        }
        View decor = w.getDecorView();
        int flags = View.SYSTEM_UI_FLAG_LAYOUT_STABLE
            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION;
        decor.setSystemUiVisibility(flags);
        if (Build.VERSION.SDK_INT >= 30) {
            w.setDecorFitsSystemWindows(false);
        }
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams lp = w.getAttributes();
            lp.layoutInDisplayCutoutMode =
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            w.setAttributes(lp);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        boolean force2d = false;
        try { force2d = getResources().getBoolean(R.bool.map_2d); } catch (Exception ignored) {}
        if (globeView != null && force2d) {
            globeView.setUse2dFallback(true);
        } else if (globeView != null && isLowMemory()) {
            globeView.setUse2dFallback(true);
        } else if (globeView != null) {
            // Not low-memory: restore 3D if we had fallen back.
            try {
                android.app.ActivityManager am =
                    (android.app.ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
                android.app.ActivityManager.MemoryInfo mi =
                    new android.app.ActivityManager.MemoryInfo();
                am.getMemoryInfo(mi);
                if (!mi.lowMemory) globeView.setUse2dFallback(false);
            } catch (Exception ignored) {}
        }
        if (!stateReceiverRegistered) {
            IntentFilter filter = new IntentFilter(ZeroNodeVpnService.ACTION_STATE);
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(vpnStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(vpnStateReceiver, filter);
            }
            stateReceiverRegistered = true;
        }
        syncFromService();
        // Resume live status/progress polling and the session clock.
        startPolling();
        if (globeView != null) globeView.resumeFromBackground();
        if (isConnectedNow()) {
            startConnectionTimer();
        }
    }

    @Override
    protected void onStop() {
        // Stop ticking, polling, and every globe frame in the background — the
        // persisted start instant keeps the elapsed time exact on return.
        // pauseForBackground() now also recycles the globe bitmap + borders
        // (see GlobeView.updateRenderingState) so onStop() drops RSS to
        // native-only. This is how we meet <50 MB background / <50 MB idle.
        if (globeView != null) globeView.pauseForBackground();
        stopPolling();
        stopConnectionTimer();
        // Hint the runtime to GC immediately: the globe was the largest
        // short-lived allocation; low-memory killers run before GC does.
        System.gc();
        if (stateReceiverRegistered) {
            try {
                unregisterReceiver(vpnStateReceiver);
            } catch (Exception ignored) {
            }
            stateReceiverRegistered = false;
        }
        super.onStop();
    }

    @Override
    protected void onResume() {
        super.onResume();
        syncFromService();
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        // TRIM_MEMORY_RUNNING_CRITICAL (10) is when the system is about to
        // kill us. Drop the two biggest short-lived allocations first:
        // the globe bitmap and any WebView-held icon bitmaps. The 2D
        // fallback then keeps the card usable without the 3D cost.
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL && globeView != null) {
            globeView.setUse2dFallback(true);
            System.gc();
        }
    }

    @Override
    public void onBackPressed() {
        if (onboardingPage != null && onboardingPage.getVisibility() == View.VISIBLE) {
            return;
        }
        if (guidePage != null && guidePage.getVisibility() == View.VISIBLE) {
            closeGuide();
            return;
        }
        if (settingsPage != null && settingsPage.getVisibility() == View.VISIBLE) {
            closeSettings();
            return;
        }
        if (appProtectPage != null && appProtectPage.getVisibility() == View.VISIBLE) {
            closeAppProtectPage();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingShare(intent);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    /** Keep UI honest after notification disconnect / process restore. */
    private void syncFromService() {
        boolean up = ZeroNodeVpnService.isRunning();
        String st = ZeroNodeVpnService.lastStatus();
        if (up || (st != null && st.startsWith("OK"))) {
            if (up) {
                vpnActive = true;
                connecting = false;
                activePhase = "connected";
                targetProgress = 1f;
                updateConnectionPill("connected",
                    pendingVpn != null ? pendingVpn.session : ZeroNodeVpnService.lastKind());
            }
        } else if (!connecting && !torSocksUp) {
            if (vpnActive || "connected".equals(activePhase) || "connecting".equals(activePhase)) {
                vpnActive = false;
                activePhase = "disconnected";
                targetProgress = 0f;
                updateConnectionPill("disconnected", null);
                setProgressUi("idle", 0f, "Idle");
            }
        }
        updatePrimaryButton();
    }

    private void applyExternalVpnState(String state, String message) {
        if (state == null) return;
        if ("disconnected".equals(state)) {
            connecting = false;
            vpnActive = false;
            torSocksUp = false;
            torSocksPort = 0;
            pendingVpn = null;
            clearPendingVpnPersist();
            activePhase = "disconnected";
            targetProgress = 0f;
            displayProgress = 0f;
            updateConnectionPill("disconnected", null);
            setProgressUi("idle", 0f, "Idle");
            cancelProgressHide();
            setNotice(message != null && message.length() > 0 ? message : "Disconnected.");
            updatePrimaryButton();
            applyProgressDisplay();
            refreshPublicIp(true);
        } else if ("connected".equals(state)) {
            connecting = false;
            vpnActive = true;
            activePhase = "connected";
            targetProgress = 1f;
            updateConnectionPill("connected",
                pendingVpn != null ? pendingVpn.session : message);
            setProgressUi(message != null ? message : "vpn", 1f, "active");
            updatePrimaryButton();
            setNotice(null);
            armProgressHide();
            scheduleTunnelIpRefresh();
        } else if ("error".equals(state)) {
            connecting = false;
            vpnActive = false;
            activePhase = "error";
            targetProgress = 0f;
            updateConnectionPill("error", null);
            setProgressUi("error", 0f, message);
            setNotice(message != null ? message : "VPN error");
            updatePrimaryButton();
        } else if ("connecting".equals(state)) {
            connecting = true;
            activePhase = "connecting";
            showProgressCard();
            updateConnectionPill("connecting", message);
            updatePrimaryButton();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == IMPORT_REQUEST_CODE && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            if (uri != null) readImportedFile(uri);
            return;
        }
        if (requestCode >= VPN_REQUEST_CODE && requestCode < 65535) {
            if (pendingVpn == null) restorePendingVpnIfAny();
            if (!validPendingVpn(pendingVpn) || requestCode != pendingVpn.permissionCode) return;
            if (resultCode == RESULT_OK) {
                if (pendingVpn != null) {
                    startPendingVpnService();
                } else {
                    connecting = false;
                    setNotice("VPN permission granted, but no pending profile. Tap Connect again.");
                    activePhase = "error";
                    updateConnectionPill("error", null);
                    updatePrimaryButton();
                }
            } else {
                boolean wasTor = pendingVpn != null && "tor".equals(pendingVpn.kind);
                connecting = false;
                torSocksUp = false;
                torSocksPort = 0;
                pendingVpn = null;
                clearPendingVpnPersist();
                if (wasTor) {
                    new Thread(new Runnable() {
                        @Override public void run() {
                            try { NativeBridge.stopEverything(); } catch (Exception ignored) {}
                        }
                    }, "zn-tor-cancel").start();
                }
                setNotice("VPN permission denied.");
                activePhase = "error";
                targetProgress = 0f;
                updateConnectionPill("error", null);
                updatePrimaryButton();
            }
        }
    }

    private void startPendingVpnService() {
        if (pendingVpn == null) {
            restorePendingVpnIfAny();
        }
        if (pendingVpn == null) {
            connecting = false;
            setNotice("Nothing to connect.");
            return;
        }
        if (!validPendingVpn(pendingVpn) || disconnecting) {
            pendingVpn = null;
            connecting = false;
            clearPendingVpnPersist();
            setNotice("This connection was cancelled or deleted.");
            return;
        }
        persistPendingVpn(pendingVpn);
        Intent intent = ZeroNodeVpnService.startIntent(
            this,
            pendingVpn.kind,
            pendingVpn.session,
            pendingVpn.clientAddress,
            pendingVpn.dns,
            pendingVpn.profile,
            pendingVpn.host,
            pendingVpn.port,
            pendingVpn.user,
            pendingVpn.password,
            pendingVpn.method,
            pendingVpn.extra
        );
        intent.putExtra(ZeroNodeVpnService.EXTRA_PROFILE_ID, pendingVpn.profileId);
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(intent);
            } else {
                startService(intent);
            }
        } catch (Exception e) {
            // Fallback for some OEMs
            try {
                startService(intent);
            } catch (Exception e2) {
                connecting = false;
                setNotice("Could not start VPN service: " + e2.getMessage());
                activePhase = "error";
                updateConnectionPill("error", null);
                updatePrimaryButton();
                return;
            }
        }
        vpnActive = true;
        connecting = true;
        activePhase = "connecting";
        updateConnectionPill("connecting", pendingVpn.session);
        targetProgress = Math.max(targetProgress, 0.55f);
        setNotice("VPN starting (" + pendingVpn.kind + ")…");
        updatePrimaryButton();
        handler.postDelayed(new Runnable() {
            @Override
            public void run() {
                checkServiceResult();
            }
        }, 1800);
        // Auto-refresh exit IP after tunnel is likely ready (manual button uses same path)
        scheduleTunnelIpRefresh();
    }

    /** Multiple delayed refreshes so WireGuard exit IP settles. */
    private void scheduleTunnelIpRefresh() {
        int[] delaysMs = new int[]{1800, 4000, 8000};
        for (final int delay : delaysMs) {
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (vpnActive || ZeroNodeVpnService.isRunning() || torSocksUp) {
                        refreshPublicIp(true);
                    }
                }
            }, delay);
        }
    }

    private void checkServiceResult() {
        String st = ZeroNodeVpnService.lastStatus();
        if (st != null && st.startsWith("ERR")) {
            connecting = false;
            vpnActive = false;
            activePhase = "error";
            Map<String, String> kv = parseKV(st);
            String msg = kv.get("message") != null ? kv.get("message") : st;
            setNotice("VPN failed: " + msg);
            setProgressUi("error", 0f, msg);
            updateConnectionPill("error", null);
            updatePrimaryButton();
        } else if (ZeroNodeVpnService.isRunning() || (st != null && st.startsWith("OK"))) {
            connecting = false;
            vpnActive = true;
            activePhase = "connected";
            targetProgress = 1f;
            setProgressUi(pendingVpn != null ? pendingVpn.kind : "vpn", 1f, "active");
            updateConnectionPill("connected", pendingVpn != null ? pendingVpn.session : null);
            updatePrimaryButton();
            setNotice(null);
        } else if (connecting) {
            // Still coming up — check again
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    checkServiceResult();
                }
            }, 1500);
        }
    }

    /** Apply the locked-map setting to the live map immediately. */
    void applyMapLock() {
        if (globeView != null) {
            globeView.setTouchLocked(MapSettings.locked(this));
        }
    }

    // ─── Layout ───────────────────────────────────────────────────────────

    private View buildLayout() {
        rootFrame = new FrameLayout(this);
        rootFrame.setBackgroundColor(0xFF121212);

        SleekScrollView scroll = new SleekScrollView(this);
        homeScroller = scroll;
        scroll.setFillViewport(true);
        // Main/home section: no scrollbar on the full screen (bars live only
        // inside dropdowns/lists). Added in v0.4.34 per user report.
        scroll.setBarEnabled(false);
        scroll.setBackgroundColor(0xFF121212);
        try {
            scroll.setSmoothScrollingEnabled(true);
        } catch (Exception ignored) {
        }
        LinearLayout root = new LinearLayout(this);
        mainScrollRoot = root;
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(0, 0, 0, dp(24) + statusBarInsetPx() / 2);
        scroll.addView(root, mm());

        root.addView(buildGlobeSection());
        root.addView(statusBanner = banner());
        // VPN section first, then app protection, then the IP details block
        // (public address + "enter any IPv4/IPv6" lookup) below both.
        homeProtocolCard = buildProtocolCard();
        root.addView(homeProtocolCard);
        homeAppSelectionCard = buildAppSplitCard();
        root.addView(homeAppSelectionCard);
        root.addView(buildIpDetailsCard());
        root.addView(buildNodesCard());
        root.addView(buildBottomActions());
        root.addView(buildVersionFooter());

        rootFrame.addView(scroll, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));
        rootFrame.addView(buildDropOverlay(), new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));
        rootFrame.addView(buildAppProtectPage(), new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));
        settingsPage = SettingsScreen.build(this);
        rootFrame.addView(settingsPage, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));
        guidePage = GuideScreen.build(this);
        rootFrame.addView(guidePage, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));
        onboardingPage = OnboardingScreen.build(this);
        rootFrame.addView(onboardingPage, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // Full-screen drag target (overlay + content)
        installDropTarget(rootFrame);
        rootFrame.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public android.view.WindowInsets onApplyWindowInsets(
                View v, android.view.WindowInsets insets
            ) {
                int top = extractTopInset(insets);
                int bottom = extractBottomInset(insets);
                applyTopOverlayInsets(top, bottom);
                return v.onApplyWindowInsets(insets);
            }
        });
        rootFrame.post(new Runnable() {
            @Override public void run() {
                applyTopOverlayInsets(statusBarInsetPx(), 0);
            }
        });
        return rootFrame;
    }

    private void applyTopOverlayInsets(int topInset, int bottomInset) {
        if (topInset <= 0) topInset = statusBarInsetPx();
        fitGlobeHeight(topInset);
        if (lockStrip != null) {
            ViewGroup.LayoutParams raw = lockStrip.getLayoutParams();
            if (raw instanceof FrameLayout.LayoutParams) {
                FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) raw;
                int targetTop = topInset + dp(8);
                if (lp.topMargin != targetTop) {
                    lp.topMargin = targetTop;
                    lockStrip.setLayoutParams(lp);
                }
            }
        }
        if (homeScroller != null) {
            homeScroller.setBarInsets(topInset, bottomInset);
        }
        if (mainScrollRoot != null && bottomInset > 0) {
            int padB = dp(24) + bottomInset / 2;
            if (mainScrollRoot.getPaddingBottom() != padB) {
                mainScrollRoot.setPadding(0, 0, 0, padB);
            }
        }
    }

    /**
     * Size the map so that, with Home scrolled to the very top, the bottom of
     * App selection is also the bottom of the visible screen. The two cards
     * below the globe are measured on the current device and protocol, rather
     * than relying on one fixed dp height that only fitted one display.
     */
    private void fitGlobeHeight(int topInset) {
        if (globeWrap == null) return;
        int viewport = rootFrame != null ? rootFrame.getHeight() : 0;
        if (viewport <= 0) {
            viewport = getResources().getDisplayMetrics().heightPixels;
        }
        int below = 0;
        if (homeProtocolCard != null) below += homeProtocolCard.getHeight();
        if (homeAppSelectionCard != null) below += homeAppSelectionCard.getHeight();
        int fallback = dp(376) + topInset;
        int target = below > 0 ? viewport - below : fallback;
        // Keep the sphere legible on unusually short screens.
        target = Math.max(dp(308) + topInset, target);
        // Map is exactly 10% taller than the fitted viewport share (v0.4.34).
        target = Math.round(target * 1.10f);
        ViewGroup.LayoutParams lp = globeWrap.getLayoutParams();
        if (lp != null && lp.height != target) {
            lp.height = target;
            globeWrap.setLayoutParams(lp);
        }
    }

    private void refitGlobeAfterLayout() {
        if (rootFrame == null) return;
        rootFrame.post(new Runnable() {
            @Override public void run() {
                fitGlobeHeight(statusBarInsetPx());
            }
        });
    }

    /**
     * Full-screen "Drop files here" layer — shown only while the user is
     * dragging .conf / ss:// keys (file dock / multi-window), like a web drop zone.
     */
    private View buildDropOverlay() {
        LinearLayout overlay = new LinearLayout(this);
        overlay.setOrientation(LinearLayout.VERTICAL);
        overlay.setGravity(Gravity.CENTER);
        overlay.setPadding(dp(28), dp(28), dp(28), dp(28));
        overlay.setVisibility(View.GONE);
        overlay.setClickable(true);
        overlay.setFocusable(false);

        GradientDrawable bg = new GradientDrawable();
        bg.setColor(0xE6080A0C);
        overlay.setBackground(bg);

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER);
        card.setPadding(dp(28), dp(36), dp(28), dp(36));
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setCornerRadius(dp(20));
        cardBg.setColor(0xFF12151A);
        cardBg.setStroke(dp(2), 0xFFE8EAED);
        card.setBackground(cardBg);

        TextView icon = new TextView(this);
        icon.setText("⬇");
        icon.setTextSize(42);
        icon.setGravity(Gravity.CENTER);
        icon.setTextColor(0xFFE8EAED);
        card.addView(icon, mw());

        dropOverlayTitle = new TextView(this);
        dropOverlayTitle.setText("Drop VPN profile here");
        dropOverlayTitle.setTextColor(Color.WHITE);
        dropOverlayTitle.setTextSize(20);
        dropOverlayTitle.setTypeface(null, Typeface.BOLD);
        dropOverlayTitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams tlp = mw();
        tlp.topMargin = dp(12);
        card.addView(dropOverlayTitle, tlp);

        dropOverlayHint = new TextView(this);
        dropOverlayHint.setText("Accepts WireGuard .conf and Outline keys");
        dropOverlayHint.setTextColor(0xFFAAAAAA);
        dropOverlayHint.setTextSize(14);
        dropOverlayHint.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams hlp = mw();
        hlp.topMargin = dp(10);
        card.addView(dropOverlayHint, hlp);

        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        clp.leftMargin = dp(16);
        clp.rightMargin = dp(16);
        overlay.addView(card, clp);
        dropOverlay = overlay;
        return overlay;
    }

    private View hairline() {
        View v = new View(this);
        v.setBackgroundColor(0x22FFFFFF);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1) / 2)
        );
        lp.leftMargin = dp(16);
        lp.rightMargin = dp(16);
        v.setLayoutParams(lp);
        return v;
    }

    private View buildHeader() {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        // Compact chrome under globe — no extra status-bar black strip
        header.setPadding(dp(16), dp(8), dp(16), dp(6));
        header.setBackgroundColor(Color.TRANSPARENT);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText(R.string.app_name);
        title.setTextColor(Color.WHITE);
        title.setTextSize(20);
        title.setTypeface(null, Typeface.BOLD);
        titles.addView(title, mw());
        TextView sub = new TextView(this);
        sub.setText(R.string.subtitle);
        sub.setTextColor(0xFF888888);
        sub.setTextSize(11);
        titles.addView(sub, mw());
        header.addView(titles, new LinearLayout.LayoutParams(0, vw(), 1f));

        connectionPill = new TextView(this);
        connectionPill.setTextSize(10);
        connectionPill.setTypeface(Typeface.MONOSPACE);
        connectionPill.setPadding(dp(10), dp(8), dp(10), dp(8));
        connectionPill.setGravity(Gravity.CENTER);
        updateConnectionPill("disconnected", null);
        header.addView(connectionPill, vw(), vw());
        return header;
    }

    private int extractTopInset(android.view.WindowInsets insets) {
        if (insets == null) return 0;
        int top = 0;
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                top = insets.getInsetsIgnoringVisibility(
                    android.view.WindowInsets.Type.statusBars()
                        | android.view.WindowInsets.Type.displayCutout()
                ).top;
            } catch (Exception ignored) {
            }
        }
        if (top <= 0) {
            top = insets.getStableInsetTop();
        }
        if (Build.VERSION.SDK_INT >= 28 && insets.getDisplayCutout() != null) {
            top = Math.max(top, insets.getDisplayCutout().getSafeInsetTop());
        }
        return top;
    }

    private int extractBottomInset(android.view.WindowInsets insets) {
        if (insets == null) return 0;
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                return insets.getInsetsIgnoringVisibility(
                    android.view.WindowInsets.Type.navigationBars()
                ).bottom;
            } catch (Exception ignored) {
            }
        }
        return insets.getStableInsetBottom();
    }

    int statusBarInsetPx() {
        // The real inset covers display cutouts and tall status bars; the
        // android:dimen resource is only a fallback for the first layout pass
        // before the window is attached.
        try {
            Window w = getWindow();
            if (w != null) {
                int top = extractTopInset(w.getDecorView().getRootWindowInsets());
                if (top > 0) return top;
            }
        } catch (Exception ignored) {
        }
        int resId = getResources().getIdentifier("status_bar_height", "dimen", "android");
        if (resId > 0) {
            try {
                return getResources().getDimensionPixelSize(resId);
            } catch (Exception ignored) {
            }
        }
        return dp(24);
    }

    private TextView banner() {
        TextView t = new TextView(this);
        t.setTextColor(Color.WHITE);
        t.setTextSize(12);
        t.setPadding(dp(16), dp(8), dp(16), dp(8));
        t.setBackgroundColor(0xFF141414);
        t.setVisibility(View.GONE);
        return t;
    }

    /** Full-bleed globe with floating chrome — flag + IP live on the pin. */
    private View buildGlobeSection() {
        FrameLayout wrap = new FrameLayout(this);
        globeWrap = wrap;
        wrap.setBackgroundColor(Color.TRANSPARENT);
        // Map vertical size: 376dp initial frame (~10% taller than the old
        // 342dp); fitGlobeHeight() then adds exactly 10% on top of its fit.
        int globeH = dp(376) + statusBarInsetPx();
        LinearLayout.LayoutParams wlp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, globeH
        );
        wrap.setLayoutParams(wlp);

        boolean is2d = false;
        try { is2d = getResources().getBoolean(R.bool.map_2d); } catch (Exception ignored) {}
        GlobeView.FORCE_2D = is2d;
        globeView = new GlobeView(this);
        try {
            if (is2d) globeView.setUse2dFallback(true);
        } catch (Exception ignored) {}
        globeView.setTouchLocked(MapSettings.locked(this));
        globeView.setOnPinTapListener(new GlobeView.OnPinTapListener() {
            @Override public void onPinTap() { showPinDetails(); }
            @Override public void onGlobeTap() { hidePinDetails(); }
        });
        wrap.addView(globeView, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // Transparent lock overlay at the top of the globe section — sits cleanly
        // below the notification bar and scrolls away with the globe section.
        lockStrip = buildLockBadge();
        FrameLayout.LayoutParams lockLp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
            Gravity.TOP | Gravity.CENTER_HORIZONTAL
        );
        lockLp.topMargin = statusBarInsetPx() + dp(8);
        wrap.addView(lockStrip, lockLp);

        // Tor layers on the top of the map (below the lock/timer): Entry →
        // Middle → Exit with purple fill. Visible only while Tor is building
        // its circuit; fades away once connected.
        torLayersOverlay = new TorLayersView(this);
        torLayersOverlay.setVisibility(View.GONE);
        torLayersOverlay.setAlpha(1f);
        FrameLayout.LayoutParams layersLp = new FrameLayout.LayoutParams(
            dp(264), dp(64),
            Gravity.TOP | Gravity.CENTER_HORIZONTAL
        );
        layersLp.topMargin = statusBarInsetPx() + dp(80);
        layersLp.leftMargin = dp(12);
        layersLp.rightMargin = dp(12);
        wrap.addView(torLayersOverlay, layersLp);

        // Pin-tap popover (top of the map, dark translucent): short details
        // first; tapping the card expands to the full detail set. A tap
        // anywhere else on the map dismisses it (GlobeView callback above).
        pinDetailsCard = new LinearLayout(this);
        pinDetailsCard.setOrientation(LinearLayout.VERTICAL);
        pinDetailsCard.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable pinBg = new GradientDrawable();
        pinBg.setCornerRadius(dp(12));
        pinBg.setColor(0xE6121418);
        pinBg.setStroke(dp(1), 0x33FFFFFF);
        pinDetailsCard.setBackground(pinBg);
        pinDetailsCard.setClickable(true);
        pinDetailsCard.setFocusable(true);
        pinDetailsCard.setVisibility(View.GONE);
        pinDetailsCard.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                pinDetailsExpanded = !pinDetailsExpanded;
                renderPinDetails();
            }
        });
        FrameLayout.LayoutParams pinLp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        pinLp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
        pinLp.topMargin = statusBarInsetPx() + dp(78);
        pinLp.leftMargin = dp(12);
        pinLp.rightMargin = dp(12);
        wrap.addView(pinDetailsCard, pinLp);

        // The exit address and flag live on the globe pin and in the IP
        // details section below — no translucent overlay bar duplicating them.
        torExitNote = new TextView(this);
        torExitNote.setText("Tor rotates exit IPs per circuit \u2014 apps may show different IPs.");
        torExitNote.setTextColor(0xFFE9D5FF);
        torExitNote.setTextSize(10);
        torExitNote.setGravity(Gravity.CENTER);
        torExitNote.setSingleLine(false);
        torExitNote.setPadding(dp(10), dp(6), dp(10), dp(6));
        GradientDrawable torNoteBg = new GradientDrawable();
        torNoteBg.setCornerRadius(dp(10));
        torNoteBg.setColor(0xCC1E1028);
        torNoteBg.setStroke(dp(1), 0xFFA855F7);
        torExitNote.setBackground(torNoteBg);
        torExitNote.setVisibility(View.GONE);
        FrameLayout.LayoutParams torNoteLp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        torNoteLp.gravity = Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL;
        torNoteLp.leftMargin = dp(12);
        torNoteLp.rightMargin = dp(12);
        torNoteLp.bottomMargin = dp(48);
        wrap.addView(torExitNote, torNoteLp);

        // Soft grey haze across the seam between map and buttons below: a
        // short transparent-to-background gradient so the boundary is not a
        // hard high-contrast line. Non-interactive, sits behind the dock.
        View seamHaze = new View(this);
        GradientDrawable hazeBg = new GradientDrawable(
            GradientDrawable.Orientation.TOP_BOTTOM,
            new int[]{0x00121212, 0xFF121212});
        seamHaze.setBackground(hazeBg);
        seamHaze.setClickable(false);
        seamHaze.setFocusable(false);
        FrameLayout.LayoutParams hazeLp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(16)
        );
        hazeLp.gravity = Gravity.BOTTOM;
        wrap.addView(seamHaze, hazeLp);

        LinearLayout dock = new LinearLayout(this);
        dock.setOrientation(LinearLayout.HORIZONTAL);
        dock.setGravity(Gravity.CENTER_VERTICAL);
        dock.setPadding(dp(12), 0, dp(12), dp(12));
        dock.addView(buildRefreshIpChip(), vw(), vw());
        progressCard = buildProgressHover();
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(0, dp(28), 1f);
        plp.leftMargin = dp(8);
        dock.addView(progressCard, plp);
        FrameLayout.LayoutParams dlp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        dlp.gravity = Gravity.BOTTOM;
        wrap.addView(dock, dlp);
        updateConnectionPill("disconnected", null);
        return wrap;
    }

    /**
     * Top status glyph: transparent Material lock icon overlay sitting at the
     * top-centre of the globe section (no box, no haze, no border — scrolls
     * away with the section). Red unlocked when idle, green locked on VPN,
     * purple locked on Tor (or Tor glyph when AES-256 is off). Session clock
     * sits below it in white-grey only while connected.
     */
    /**
     * Top status glyph: standard Material Symbols Outlined lock (connected)
     * and lock_open_right (idle) — the normal professional shape used by other
     * VPNs, not a custom padlock. Transparent, top-centre of the globe section
     * (scrolls away). Muted red unlocked, muted green locked on VPN, muted
     * purple locked on Tor. Session clock below in white-grey while connected.
     */
    private View buildLockBadge() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setGravity(Gravity.CENTER_HORIZONTAL);
        col.setBackgroundColor(Color.TRANSPARENT);
        col.setClickable(false);
        col.setFocusable(false);
        col.setClipChildren(false);
        col.setClipToPadding(false);
        lockBadge = col;

        lockIcon = new AnimatedLockView(this);
        // Bright state-coloured glyph only — no glow disc or box behind it.
        // The shackle itself animates open/shut (see AnimatedLockView).
        lockIcon.setTintColor(MUTED_RED);
        lockIcon.setLocked(false, false);
        lockIcon.setContentDescription("Disconnected");
        col.addView(lockIcon, new LinearLayout.LayoutParams(dp(34), dp(34)));

        // Discreet state word under the lock: "Protected" (green/purple) only
        // while a tunnel is live, "Connecting…" while dialling, else hidden.
        lockStateView = new TextView(this);
        lockStateView.setTextColor(TIMER_COLOR);
        lockStateView.setTextSize(9);
        lockStateView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        lockStateView.setGravity(Gravity.CENTER_HORIZONTAL);
        lockStateView.setSingleLine(true);
        lockStateView.setIncludeFontPadding(false);
        lockStateView.setLetterSpacing(0.08f);
        lockStateView.setPadding(0, dp(2), 0, 0);
        lockStateView.setVisibility(View.GONE);
        col.addView(lockStateView, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        connectionTimerView = new TextView(this);
        connectionTimerView.setText("");
        connectionTimerView.setTextColor(TIMER_COLOR); // white-grey, always
        connectionTimerView.setTextSize(12);
        connectionTimerView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        connectionTimerView.setGravity(Gravity.CENTER_HORIZONTAL);
        connectionTimerView.setSingleLine(true);
        connectionTimerView.setIncludeFontPadding(false);
        connectionTimerView.setLetterSpacing(0.02f);
        connectionTimerView.setPadding(0, dp(4), 0, 0);
        connectionTimerView.setVisibility(View.GONE);
        col.addView(connectionTimerView, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ));

        // Seed state so the first real update doesn't flash.
        lockGlyphColor = MUTED_RED;
        lockGlyphLocked = false;
        return col;
    }

    // ─── Glyph palette ─────────────────────────────────────────────────────
    // Red while idle, purple throughout a Tor session, green once an encrypted
    // VPN tunnel (WireGuard/Outline) is live — matching the wire encryption.

    private int capsuleGlyph(boolean tor, boolean live) {
        if (tor) return MUTED_PURPLE;
        return live ? MUTED_GREEN : MUTED_RED;
    }

    /** Proper lock animation: tint + shackle swing (no icon swap, no pop). */
    private void animateCapsule(final int glyphTint, final boolean locked, final boolean tor) {
        if (lockBadge == null || lockIcon == null) return;
        lockGlyphColor = glyphTint;
        lockGlyphLocked = locked;
        lockIcon.setTintColor(glyphTint);
        lockIcon.setLocked(locked, true);
        lockIcon.setContentDescription(
            tor ? (locked ? "Tor connected" : "Tor connecting")
                : (locked ? "Connected" : "Disconnected"));
    }

    private View buildRefreshIpChip() {
        LinearLayout chip = new LinearLayout(this);
        chip.setOrientation(LinearLayout.HORIZONTAL);
        chip.setGravity(Gravity.CENTER);
        chip.setPadding(dp(10), dp(5), dp(10), dp(5));
        chip.setMinimumHeight(dp(26));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(10));
        bg.setColor(0xCC14181E);
        bg.setStroke(dp(1), 0x2AFFFFFF);
        chip.setBackground(bg);
        chip.setClickable(true);
        chip.setFocusable(true);
        chip.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (isTorConnected() || (connecting && isTorSession())) {
                    showTorRefreshExplanation();
                } else if (!refreshIpLoading) {
                    refreshPublicIp(true);
                } else {
                    setNotice("Refreshing IP\u2026");
                }
            }
        });
        refreshIpSpin = new RoundSpinnerView(this);
        refreshIpSpin.setVisibility(View.GONE);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(dp(12), dp(12));
        slp.rightMargin = dp(6);
        chip.addView(refreshIpSpin, slp);
        refreshIpLabel = new TextView(this);
        refreshIpLabel.setText("Refresh IP");
        refreshIpLabel.setTextColor(0xFFE8E8E8);
        refreshIpLabel.setTextSize(10);
        refreshIpLabel.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        refreshIpLabel.setIncludeFontPadding(false);
        refreshIpLabel.setSingleLine(true);
        chip.addView(refreshIpLabel, vw(), vw());
        refreshIpChip = chip;
        return chip;
    }

    private void setRefreshLoading(boolean on) {
        refreshIpLoading = on;
        if (refreshIpSpin != null) {
            refreshIpSpin.setVisibility(on ? View.VISIBLE : View.GONE);
        }
        updateRefreshChipState();
    }

    /** Frozen/frosted look while Tor is up (still tappable: explains why). */
    private void updateRefreshChipState() {
        if (refreshIpChip == null) return;
        boolean frozen = isTorConnected() || (connecting && isTorSession())
            || refreshIpLoading;
        refreshIpChip.setAlpha(frozen ? 0.45f : 1f);
        if (refreshIpLabel != null) {
            refreshIpLabel.setTextColor(frozen ? 0xFF8A9098 : 0xFFE8E8E8);
        }
    }

    private void showTorRefreshExplanation() {
        AlertDialog dialog = new AlertDialog.Builder(this,
                android.R.style.Theme_Material_Dialog_Alert)
            .setTitle("Refresh IP unavailable under Tor")
            .setMessage("Tor picks a new exit relay for every circuit, so there is "
                + "no single stable address to refresh: your apparent IP can change "
                + "on its own between apps and over time. Disconnect Tor, or use "
                + "WireGuard / Outline, to refresh a stable exit IP.")
            .setPositiveButton("Open Guide", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface d, int which) {
                    openGuide();
                }
            })
            .setNegativeButton("Close", null)
            .create();
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(darkDialogBackground());
        }
        dialog.show();
        polishDialogButtons(dialog);
    }

    private Button compactChip(String text, View.OnClickListener l) {
        Button b = new Button(this);
        styleButton(b, text, 0xCC14181E, 0xFFE8E8E8);
        b.setTextSize(11);
        b.setOnClickListener(l);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(10));
        bg.setColor(0xCC14181E);
        bg.setStroke(dp(1), 0x2AFFFFFF);
        b.setBackground(bg);
        return b;
    }

    private View buildProgressHover() {
        LinearLayout hover = new LinearLayout(this);
        hover.setOrientation(LinearLayout.HORIZONTAL);
        hover.setGravity(Gravity.CENTER_VERTICAL);
        hover.setPadding(dp(10), dp(5), dp(8), dp(5));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(10));
        bg.setColor(0x9910181C);
        bg.setStroke(dp(1), 0x2AFFFFFF);
        hover.setBackground(bg);
        hover.setVisibility(View.GONE);
        hover.setAlpha(0f);

        progressBar = new CyberProgressBar(this);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, dp(8), 1f);
        hover.addView(progressBar, blp);

        progressPercent = new TextView(this);
        progressPercent.setText("0%");
        progressPercent.setTextColor(0xFFE8EAED);
        progressPercent.setTypeface(Typeface.MONOSPACE);
        progressPercent.setTextSize(10);
        progressPercent.setIncludeFontPadding(false);
        progressPercent.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        progressPercent.setMinWidth(dp(32));
        LinearLayout.LayoutParams pctLp = new LinearLayout.LayoutParams(vw(), vw());
        pctLp.leftMargin = dp(8);
        hover.addView(progressPercent, pctLp);

        progressLabel = new TextView(this);
        progressLabel.setVisibility(View.GONE);
        return hover;
    }

    private View buildIpDetailsCard() {
        LinearLayout card = softSection();
        card.addView(sectionTitle("IP details", 0xFFE8EAED), mw());
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(14), dp(12), dp(12), dp(12));
        GradientDrawable headerBg = new GradientDrawable();
        headerBg.setCornerRadius(dp(10));
        headerBg.setColor(0xFF14181E);
        headerBg.setStroke(dp(1), 0x2AFFFFFF);
        header.setBackground(headerBg);
        header.setClickable(true);
        header.setFocusable(true);
        LinearLayout.LayoutParams headerLp = mw();
        headerLp.topMargin = dp(10);
        LinearLayout ipTexts = new LinearLayout(this);
        ipTexts.setOrientation(LinearLayout.VERTICAL);
        ipTexts.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout v4Row = new LinearLayout(this);
        v4Row.setOrientation(LinearLayout.HORIZONTAL);
        v4Row.setGravity(Gravity.CENTER_VERTICAL);
        v4Row.addView(ipFamilyLabel("IPv4"));
        deviceV4View = new TextView(this);
        deviceV4View.setTextColor(Color.WHITE);
        deviceV4View.setTextSize(15);
        deviceV4View.setTypeface(Typeface.MONOSPACE);
        deviceV4View.setSingleLine(true);
        deviceV4View.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        v4Row.addView(deviceV4View, new LinearLayout.LayoutParams(0, vw(), 1f));
        ipTexts.addView(v4Row, mw());

        deviceV6Row = new LinearLayout(this);
        deviceV6Row.setOrientation(LinearLayout.HORIZONTAL);
        deviceV6Row.setGravity(Gravity.CENTER_VERTICAL);
        deviceV6Row.addView(ipFamilyLabel("IPv6"));
        deviceV6View = new TextView(this);
        deviceV6View.setTextColor(0xFF8A9098);
        deviceV6View.setTextSize(12);
        deviceV6View.setTypeface(Typeface.MONOSPACE);
        // One line only in the collapsed header: a full IPv6 is 39 chars, so
        // auto-shrink 7-12sp; full multi-line IPv6 appears on click below.
        deviceV6View.setSingleLine(true);
        deviceV6View.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                deviceV6View.setAutoSizeTextTypeUniformWithConfiguration(
                    7, 12, 1, TypedValue.COMPLEX_UNIT_SP);
            }
        } catch (Exception ignored) {}
        deviceV6Row.addView(deviceV6View, new LinearLayout.LayoutParams(0, vw(), 1f));
        ipTexts.addView(deviceV6Row, mw());

        header.addView(ipTexts, new LinearLayout.LayoutParams(0, vw(), 1f));
        ipChevron = slimChevronView();
        LinearLayout.LayoutParams chevLp = new LinearLayout.LayoutParams(dp(18), dp(18));
        chevLp.leftMargin = dp(8);
        header.addView(ipChevron, chevLp);
        header.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                ipExpanded = !ipExpanded;
                if (ipCardExpanded != null) {
                    ipCardExpanded.setVisibility(ipExpanded ? View.VISIBLE : View.GONE);
                }
                if (ipChevron != null) {
                    ipChevron.animate().rotation(ipExpanded ? 180f : 0f)
                        .setDuration(160).start();
                }
            }
        });
        card.addView(header, headerLp);
        ipCardExpanded = new LinearLayout(this);
        ipCardExpanded.setOrientation(LinearLayout.VERTICAL);
        ipCardExpanded.setPadding(dp(14), dp(8), dp(14), dp(4));
        ipCardExpanded.setVisibility(View.GONE);
        card.addView(ipCardExpanded, mw());
        LinearLayout searchRow = new LinearLayout(this);
        searchRow.setOrientation(LinearLayout.HORIZONTAL);
        searchRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams searchLp = mw();
        searchLp.topMargin = dp(10);
        ipSearchInput = new EditText(this);
        ipSearchInput.setHint("Enter any IPv4/IPv6");
        ipSearchInput.setSingleLine(true);
        ipSearchInput.setTextColor(Color.WHITE);
        ipSearchInput.setHintTextColor(0xFF666666);
        ipSearchInput.setTextSize(13);
        ipSearchInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        ipSearchInput.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable searchBg = new GradientDrawable();
        searchBg.setCornerRadius(dp(8));
        searchBg.setColor(0xFF1A1D24);
        ipSearchInput.setBackground(searchBg);
        searchRow.addView(ipSearchInput, new LinearLayout.LayoutParams(0, dp(44), 1f));
        Button lookupBtn = secondaryButton("Lookup");
        lookupBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String query = ipSearchInput == null || ipSearchInput.getText() == null
                    ? "" : ipSearchInput.getText().toString().trim();
                runIpSearch(query);
            }
        });
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(dp(84), dp(44));
        btnLp.leftMargin = dp(6);
        searchRow.addView(lookupBtn, btnLp);
        card.addView(searchRow, searchLp);
        searchResultBox = new LinearLayout(this);
        searchResultBox.setOrientation(LinearLayout.VERTICAL);
        searchResultBox.setPadding(dp(14), dp(8), dp(14), dp(4));
        searchResultBox.setVisibility(View.GONE);
        card.addView(searchResultBox, mw());
        updateDeviceIpCard();
        return card;
    }

    private void updateDeviceIpCard() {
        if (deviceV4View == null) {
            return;
        }
        String v4 = publicIp != null ? publicIp : "";
        boolean v4ok = isIpv4Literal(v4);
        String v6 = publicIpV6 != null ? publicIpV6 : "";
        boolean v6ok = v6.length() > 0 && v6.contains(":");
        String v4Text = v4ok ? v4 : ("No internet".equals(v4) ? "No internet" : "\u2014");
        animateTypewriter(deviceV4View, v4Text, ipTypeGen);
        if (deviceV6Row != null) {
            deviceV6Row.setVisibility(v6ok ? View.VISIBLE : View.GONE);
        }
        if (deviceV6View != null) {
            animateTypewriter(deviceV6View, v6ok ? v6 : "", ipV6TypeGen);
        }
        renderDeviceDetailRows();
        updateTorLayers();
    }

    /**
     * Typewriter for the IP readout: the old address types back (deletes
     * right-to-left) then the new address types in left-to-right, ~70 ms per
     * character (≈2–3 s for a normal IPv4). Generation guard cancels stale
     * runs when the address changes again mid-animation.
     */
    private void animateTypewriter(
        final TextView view, final String newText, final AtomicInteger genCounter
    ) {
        if (view == null) return;
        final String next = newText == null ? "" : newText;
        String cur = view.getText() != null ? view.getText().toString() : "";
        if (cur.equals(next)) return;
        final int gen = genCounter.incrementAndGet();
        final String from = cur;
        final int stepMs = 70;
        // Phase 1: type back the old text (no-op if it was empty/placeholder).
        final int outLen = from.length();
        for (int i = 0; i < outLen; i++) {
            final int shown = outLen - i - 1;
            handler.postDelayed(new Runnable() {
                @Override public void run() {
                    if (gen != genCounter.get() || view.getText() == null) return;
                    view.setText(from.substring(0, shown));
                }
            }, (long) stepMs * (i + 1));
        }
        long base = (long) stepMs * outLen;
        // Phase 2: type in the new text.
        for (int i = 0; i < next.length(); i++) {
            final int shown = i + 1;
            handler.postDelayed(new Runnable() {
                @Override public void run() {
                    if (gen != genCounter.get()) return;
                    view.setText(next.substring(0, shown));
                }
            }, base + (long) stepMs * (i + 1));
        }
    }

    /** Small "IPv4" / "IPv6" caption in front of an address. */
    private TextView ipFamilyLabel(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextColor(0xFF6B7178);
        t.setTextSize(10);
        t.setTypeface(Typeface.MONOSPACE);
        t.setIncludeFontPadding(false);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(38), vw());
        lp.rightMargin = dp(6);
        t.setLayoutParams(lp);
        return t;
    }

    /**
     * Expanded IP details: full IPv4 + full IPv6 (untruncated, tap to copy)
     * plus rich geo including sub-city area, postal, coordinates, timezone,
     * ISP, organization, ASN, and source.
     */
    private void renderDeviceDetailRows() {
        if (ipCardExpanded == null) {
            return;
        }
        ipCardExpanded.removeAllViews();
        String v4 = publicIp != null ? publicIp.trim() : "";
        String v6 = publicIpV6 != null ? publicIpV6.trim() : "";
        boolean v4ok = isIpv4Literal(v4);
        boolean v6ok = v6.length() > 0 && v6.contains(":");

        String v4Shown = v4ok ? v4 : ("No internet".equals(v4) ? "No internet" : "Not detected");
        String v6Shown = v6ok ? v6 : "Not detected";
        addIpValueRow(ipCardExpanded, "IPv4", v4Shown, v4ok);
        addIpValueRow(ipCardExpanded, "IPv6", v6Shown, v6ok);

        IpLookup.Details primary = pickDetails();
        if (primary != null || publicCountry.length() > 0 || publicCity.length() > 0 || publicIsp.length() > 0) {
            renderGeoDetailBlock(ipCardExpanded, primary, publicCountry, publicCountryCode, publicCity, publicIsp);
        }
        if (deviceV4Details != null && deviceV6Details != null && hasGeo(deviceV6Details)) {
            String loc4 = compactGeoSummary(deviceV4Details);
            String loc6 = compactGeoSummary(deviceV6Details);
            if (loc6.length() > 0 && !loc6.equalsIgnoreCase(loc4)) {
                addDetailRow(ipCardExpanded, "IPv6 route", loc6);
            }
        }
    }

    private void renderGeoDetailBlock(
        LinearLayout box,
        IpLookup.Details d,
        String fallbackCountry,
        String fallbackCode,
        String fallbackCity,
        String fallbackIsp
    ) {
        String continent = d != null ? d.continent : "";
        String country = d != null && d.country.length() > 0 ? d.country : nz(fallbackCountry);
        String code = d != null && d.countryCode.length() == 2 ? d.countryCode : nz(fallbackCode);
        String region = d != null ? d.region : "";
        String city = d != null && d.city.length() > 0 ? d.city : nz(fallbackCity);
        String area = d != null ? d.area : "";
        String postal = d != null ? d.postal : "";
        String timezone = d != null ? d.timezone : "";
        String isp = d != null && d.isp.length() > 0 ? d.isp : nz(fallbackIsp);
        String org = d != null ? d.org : "";
        String asn = d != null ? d.asn : "";
        String countryText = country;
        if (code.length() == 2) {
            countryText = country.length() > 0 ? (countryFlag(code) + " " + country) : (countryFlag(code) + " " + code);
        }
        // Grouped, de-duplicated presentation: classification first, then
        // location, then one combined network line, then provenance/signals.
        if (d != null && d.verdictTitle.length() > 0) {
            addDetailRow(box, "Classification",
                d.verdictTitle + (d.risk > 0 ? " \u00b7 risk " + d.risk : ""));
        }
        addDetailRow(box, "Country", countryText);
        String cityText = city;
        if (area.length() > 0) {
            cityText = city.length() > 0 ? (city + " \u2014 " + area) : area;
        }
        addDetailRow(box, "City", cityText);
        if (continent.length() > 0 && region.length() == 0 && city.length() == 0) {
            addDetailRow(box, "Continent", continent);
        }
        addDetailRow(box, "Region", region);
        addDetailRow(box, "Postal", postal);
        if (d != null && !Double.isNaN(d.lat) && !Double.isNaN(d.lon) && !(d.lat == 0.0 && d.lon == 0.0)) {
            addDetailRow(box, "Coords", String.format(Locale.US, "%.4f, %.4f", d.lat, d.lon));
        }
        addDetailRow(box, "Timezone", timezone);
        if (d != null && d.hostname.length() > 0) {
            addDetailRow(box, "Hostname", d.hostname);
        }
        StringBuilder net = new StringBuilder();
        String[] netParts = {isp, org, asn};
        for (String part : netParts) {
            if (part == null || part.length() == 0) continue;
            String p = part.trim();
            if (net.length() > 0 && net.toString().toLowerCase(Locale.US).contains(p.toLowerCase(Locale.US))) {
                continue;
            }
            if (net.length() > 0) net.append(" \u00b7 ");
            net.append(p);
        }
        addDetailRow(box, "Network", net.toString());
        if (d != null) {
            String src = d.sourcesText;
            if (d.source == IpLookup.Source.OFFLINE) {
                src = src.length() > 0 ? "On-device DB-IP + intel feeds (" + src + ")"
                    : "On-device DB-IP + intel feeds";
            } else if (src.length() == 0) {
                src = "Live API";
            }
            addDetailRow(box, "Source", src);
            if (d.signalsText.length() > 0) {
                addDetailRow(box, "Signals", d.signalsText);
            }
            addCautionLine(box, d);
        }
    }

    private static String compactGeoSummary(IpLookup.Details d) {
        if (d == null) return "";
        StringBuilder sb = new StringBuilder();
        if (d.area.length() > 0) sb.append(d.area);
        if (d.city.length() > 0) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(d.city);
        }
        if (d.country.length() > 0) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(d.country);
        }
        if (d.isp.length() > 0) {
            if (sb.length() > 0) sb.append(" · ");
            sb.append(d.isp);
        }
        return sb.toString();
    }

    /** Add a full-width, untruncated monospace IP row (tap to copy when real IP). */
    private void addIpValueRow(
        LinearLayout box, final String label, final String value, boolean copyable
    ) {
        if (box == null || value == null || value.trim().length() == 0) return;
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.TOP);
        row.setPadding(0, dp(2), 0, dp(2));

        TextView k = new TextView(this);
        k.setText(label);
        k.setTextColor(0xFF7D8590);
        k.setTextSize(11);
        k.setTypeface(Typeface.MONOSPACE);
        LinearLayout.LayoutParams klp = new LinearLayout.LayoutParams(dp(42), vw());
        klp.rightMargin = dp(6);
        row.addView(k, klp);

        TextView v = new TextView(this);
        v.setText(value);
        v.setTextColor(copyable ? Color.WHITE : 0xFF8A9098);
        v.setTextSize(12);
        v.setTypeface(Typeface.MONOSPACE);
        v.setSingleLine(false);
        row.addView(v, new LinearLayout.LayoutParams(0, vw(), 1f));

        if (copyable) {
            row.setClickable(true);
            row.setFocusable(true);
            row.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View view) {
                    try {
                        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                        if (cm != null) {
                            cm.setPrimaryClip(ClipData.newPlainText(label, value));
                            setNotice("Copied " + label);
                        }
                    } catch (Exception ignored) {
                    }
                }
            });
        }
        box.addView(row, mw());
    }

    /** Add one "Label: value" line when the value is known. Returns 1 or 0. */
    private int addDetailRow(LinearLayout box, String label, String value) {
        if (box == null || value == null || value.trim().length() == 0) {
            return 0;
        }
        TextView t = new TextView(this);
        t.setText(label + ": " + value);
        t.setTextColor(0xFFC9CFD6);
        t.setTextSize(12);
        t.setSingleLine(false);
        t.setPadding(0, dp(1), 0, dp(1));
        box.addView(t, mw());
        return 1;
    }

    /** The details that actually carry geo data (IPv4 first, then IPv6). */
    private IpLookup.Details pickDetails() {
        IpLookup.Details v4 = deviceV4Details;
        IpLookup.Details v6 = deviceV6Details;
        if (v4 != null && hasGeo(v4)) {
            return v4;
        }
        if (v6 != null && hasGeo(v6)) {
            return v6;
        }
        return v4 != null ? v4 : v6;
    }

    private static boolean hasGeo(IpLookup.Details d) {
        return d != null && (d.country.length() > 0 || d.city.length() > 0
            || d.area.length() > 0 || d.region.length() > 0
            || d.postal.length() > 0 || d.timezone.length() > 0
            || d.isp.length() > 0 || d.org.length() > 0 || d.asn.length() > 0);
    }

    /**
     * Keep the globe pin in sync and show the Tor note while Tor is up.
     * The address itself is shown once — on the pin and in the IP details
     * section — never in a second translucent bar on top of the globe.
     */
    private void updateGlobeOverlay() {
        IpLookup.Details primary = pickDetails();
        String country = primary != null && primary.country.length() > 0
            ? primary.country : publicCountry;
        String code = primary != null && primary.countryCode.length() == 2
            ? primary.countryCode : publicCountryCode;
        String city = primary != null && primary.city.length() > 0
            ? primary.city : publicCity;
        String flag = countryFlag(code);
        String loc = city.length() > 0
            ? (city + (country.length() > 0 ? ", " + country : ""))
            : country;
        boolean hasV4 = publicIp != null && publicIp.length() > 0
            && !publicIp.equals("\u2014") && !publicIp.equals("No internet")
            && publicIp.indexOf('.') > 0;
        String pinIp = hasV4 ? publicIp : (publicIpV6 != null ? publicIpV6 : "");
        if (globeView != null && pinIp.length() > 0) {
            globeView.setExitBadge(flag, pinIp, loc.length() > 0 ? loc : pinIp);
        }
        boolean torNow = isTorConnected();
        if (globeView != null) {
            // Location dot: purple under Tor, green on a normal VPN, grey idle.
            globeView.setPinColor(torNow ? 0xFFA855F7
                : (vpnActive ? 0xFF3EE07F : 0xFF9AA3AD));
        }
        if (torExitNote != null) {
            boolean torEstablished = torNow && vpnActive
                && (isTorSession() || "tor".equals(ZeroNodeVpnService.lastKind()));
            if (torEstablished) {
                // Show once the circuit is established, then fade it out for
                // good after 20 s (latched until the next Tor connection).
                if (torExitNote.getVisibility() != View.VISIBLE && !torExitNoteArmed) {
                    torExitNoteArmed = true;
                    torExitNote.setVisibility(View.VISIBLE);
                    handler.removeCallbacks(torExitNoteHide);
                    handler.postDelayed(torExitNoteHide, 20000L);
                }
            } else if (!torNow) {
                handler.removeCallbacks(torExitNoteHide);
                torExitNoteArmed = false;
                torExitNote.setVisibility(View.GONE);
            } else {
                // Tor still dialling (SOCKS up, tunnel not attached yet).
                torExitNote.setVisibility(View.GONE);
            }
        }
        if (pinDetailsCard != null && pinDetailsCard.getVisibility() == View.VISIBLE) {
            renderPinDetails();
        }
    }

    private boolean isTorConnected() {
        if (torSocksUp) {
            return true;
        }
        if (vpnActive && isTorSession()) {
            return true;
        }
        if (vpnActive && "tor".equals(ZeroNodeVpnService.lastKind())) {
            return true;
        }
        return false;
    }

    private void showPinDetails() {
        if (pinDetailsCard == null) return;
        pinDetailsExpanded = false;
        renderPinDetails();
        pinDetailsCard.setVisibility(View.VISIBLE);
        pinDetailsCard.setAlpha(0f);
        pinDetailsCard.animate().alpha(1f).setDuration(180).start();
    }

    private void hidePinDetails() {
        if (pinDetailsCard == null) return;
        if (pinDetailsCard.getVisibility() == View.VISIBLE) {
            pinDetailsCard.setVisibility(View.GONE);
        }
        pinDetailsExpanded = false;
    }

    /** Short pin popover first; tap the card to expand to the full detail set. */
    private void renderPinDetails() {
        if (pinDetailsCard == null) return;
        pinDetailsCard.removeAllViews();
        IpLookup.Details d = pickDetails();
        String ip = isIpv4Literal(publicIp) ? publicIp
            : (publicIpV6 != null && publicIpV6.contains(":")) ? publicIpV6
            : (d != null ? d.ip : "");
        if (ip == null) ip = "";
        String code = d != null && d.countryCode.length() == 2 ? d.countryCode : publicCountryCode;
        String flag = countryFlag(code);
        String loc = d != null && d.city.length() > 0 ? d.city
            : (publicCity != null ? publicCity : "");
        String country = d != null && d.country.length() > 0 ? d.country
            : (publicCountry != null ? publicCountry : "");
        if (loc.length() > 0 && country.length() > 0) loc = loc + ", " + country;
        else if (loc.length() == 0) loc = country;

        TextView title = new TextView(this);
        String titleText = loc.length() > 0 ? loc : ip;
        if (flag != null && flag.length() > 0 && !"◎".equals(flag)) {
            titleText = flag + "  " + titleText;
        }
        title.setText(titleText);
        title.setTextColor(Color.WHITE);
        title.setTextSize(14);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        title.setSingleLine(false);
        pinDetailsCard.addView(title, mw());

        if (isTorConnected()) {
            TextView torLine = new TextView(this);
            torLine.setText("Tor rotates exit IPs per circuit \u2014 this address can change on its own.");
            torLine.setTextColor(0xFFC084FC);
            torLine.setTextSize(11);
            torLine.setPadding(0, dp(4), 0, dp(2));
            pinDetailsCard.addView(torLine, mw());
        }

        addDetailRow(pinDetailsCard, "IP", ip);
        addDetailRow(pinDetailsCard, "City", d != null ? d.city : publicCity);
        addDetailRow(pinDetailsCard, "Country", country);
        if (d != null && !Double.isNaN(d.lat) && !Double.isNaN(d.lon)
            && !(d.lat == 0.0 && d.lon == 0.0)) {
            addDetailRow(pinDetailsCard, "Coords",
                String.format(Locale.US, "%.4f, %.4f", d.lat, d.lon));
        }
        if (pinDetailsExpanded && d != null) {
            if (d.verdictTitle.length() > 0) {
                addDetailRow(pinDetailsCard, "Classification",
                    d.verdictTitle + (d.risk > 0 ? " \u00b7 risk " + d.risk : ""));
            }
            addDetailRow(pinDetailsCard, "Continent", d.continent);
            addDetailRow(pinDetailsCard, "Region", d.region);
            addDetailRow(pinDetailsCard, "Area", d.area);
            addDetailRow(pinDetailsCard, "Postal", d.postal);
            addDetailRow(pinDetailsCard, "Timezone", d.timezone);
            if (d.hostname.length() > 0) {
                addDetailRow(pinDetailsCard, "Hostname", d.hostname);
            }
            StringBuilder net = new StringBuilder();
            String[] netParts = {d.isp, d.org, d.asn};
            for (String part : netParts) {
                if (part == null || part.length() == 0) continue;
                if (net.length() > 0
                    && net.toString().toLowerCase(Locale.US).contains(part.toLowerCase(Locale.US))) {
                    continue;
                }
                if (net.length() > 0) net.append(" \u00b7 ");
                net.append(part);
            }
            addDetailRow(pinDetailsCard, "Network", net.toString());
            String src = d.sourcesText;
            if (d.source == IpLookup.Source.OFFLINE) {
                src = src.length() > 0 ? "On-device DB-IP + intel feeds (" + src + ")"
                    : "On-device DB-IP + intel feeds";
            } else if (src.length() == 0) {
                src = "Live API";
            }
            addDetailRow(pinDetailsCard, "Source", src);
            if (d.signalsText.length() > 0) {
                addDetailRow(pinDetailsCard, "Signals", d.signalsText);
            }
            addCautionLine(pinDetailsCard, d);
        }
        TextView hint = new TextView(this);
        hint.setText(pinDetailsExpanded
            ? "Tap anywhere on the map to close"
            : "Tap for full details \u00b7 tap map to close");
        hint.setTextColor(0xFF8A9098);
        hint.setTextSize(9);
        hint.setPadding(0, dp(6), 0, 0);
        pinDetailsCard.addView(hint, mw());
    }

    /** Small one-line caution (Tor/VPN/abuse intel grows here); tap opens the Guide. */
    private void addCautionLine(LinearLayout box, IpLookup.Details d) {
        if (box == null) return;
        String caution = cautionTextFor(d);
        if (caution == null || caution.length() == 0) return;
        TextView t = new TextView(this);
        t.setText("\u26a0 Caution: " + caution + "  Tap for Guide.");
        t.setTextColor(0xFFFFB800);
        t.setTextSize(10);
        t.setPadding(0, dp(6), 0, dp(2));
        t.setClickable(true);
        t.setFocusable(true);
        t.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openGuide(); }
        });
        box.addView(t, mw());
    }

    private String cautionTextFor(IpLookup.Details d) {
        if (d != null) {
            if (d.flagAbuser) {
                return "flagged abusive/malicious by reputation sources \u2014 expect blocks or challenges.";
            }
            if (d.flagTor) {
                return "known Tor exit node \u2014 sites may challenge or block it, and it rotates per circuit.";
            }
            if (d.flagVpn) {
                return "looks like a VPN exit \u2014 some sites block VPN addresses.";
            }
            if (d.flagProxy) {
                return "looks like a proxy endpoint \u2014 some sites block proxy addresses.";
            }
            if (d.flagDatacenter) {
                return "datacenter/hosting IP \u2014 streaming and banking sites often block these.";
            }
        }
        boolean ownIp = d == null
            || (publicIp != null && publicIp.equals(d.ip))
            || (publicIpV6 != null && publicIpV6.equals(d.ip));
        if (isTorConnected() && ownIp) {
            return "Tor exit IP \u2014 sites may challenge or block it, and it rotates per circuit.";
        }
        return "";
    }

    private IpLookup.Route currentIpRoute(final boolean tunnelUp) {
        final int socks = resolveTunnelSocksPort(tunnelUp);
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        Network vpnNet = null;
        Network activeNet = null;
        try {
            if (tunnelUp) {
                vpnNet = findVpnNetwork(cm);
            } else if (cm != null && Build.VERSION.SDK_INT >= 23) {
                activeNet = cm.getActiveNetwork();
            }
        } catch (Exception e) {
            vpnNet = null;
            activeNet = null;
        }
        final Network vpn = vpnNet;
        final Network active = activeNet;
        final int socksPort = socks;
        final boolean viaTunnel = tunnelUp;
        return new IpLookup.Route() {
            @Override public String fetch(String url) throws Exception {
                if (socksPort > 0) {
                    URL parsed = new URL(url);
                    boolean useTls = !"http".equalsIgnoreCase(parsed.getProtocol());
                    int port = parsed.getPort() < 0 ? (useTls ? 443 : 80) : parsed.getPort();
                    return httpOrHttpsViaSocks(
                        parsed.getHost(), port, parsed.getFile(), socksPort, useTls);
                }
                if (viaTunnel) {
                    if (vpn != null) {
                        URL parsed = new URL(url);
                        if ("http".equalsIgnoreCase(parsed.getProtocol())) {
                            return httpGetBody(url, vpn, 10000);
                        }
                        return httpsViaBoundSocket(vpn, url);
                    }
                    throw new java.io.IOException("tunnel expected");
                }
                return httpGetBody(url, active, 10000);
            }
        };
    }

    private IpLookup.Details detailsFromKv(String kvBlock, String fallbackIp) {
        return IpLookup.detailsFromKvBlock(kvBlock, fallbackIp, IpLookup.Source.API);
    }

    private void runIpSearch(final String query) {
        final String clean = FreeIpApi.normalizeIpLiteral(query);
        if (searchResultBox != null) {
            searchResultBox.removeAllViews();
            searchResultBox.setVisibility(View.VISIBLE);
            TextView loading = muted("Looking up\u2026");
            searchResultBox.addView(loading, mw());
        }
        if (clean.length() == 0 || clean.indexOf('<') >= 0 || clean.indexOf(' ') >= 0
            || !(clean.indexOf('.') > 0 || clean.indexOf(':') > 0)) {
            handler.post(new Runnable() {
                @Override public void run() {
                    if (searchResultBox == null) {
                        return;
                    }
                    searchResultBox.removeAllViews();
                    searchResultBox.setVisibility(View.VISIBLE);
                    TextView err = muted("Enter a valid IPv4 or IPv6 address.");
                    searchResultBox.addView(err, mw());
                }
            });
            return;
        }
        final boolean tunnelUp = vpnActive || ZeroNodeVpnService.isRunning() || torSocksUp;
        final IpLookup.Route route = currentIpRoute(tunnelUp);
        final boolean compare = OfflineIpDb.hybrid(MainActivity.this)
            && OfflineIpDb.hasDatabase(MainActivity.this);
        new Thread(new Runnable() {
            @Override public void run() {
                IpLookup.Details found = null;
                IpLookup.Result both = null;
                try {
                    if (compare) {
                        both = IpLookup.lookupCompare(MainActivity.this, clean, route);
                    } else {
                        found = IpLookup.lookupIpDetails(MainActivity.this, clean, route);
                    }
                } catch (Exception e) {
                    found = null;
                    both = null;
                }
                final IpLookup.Details result = found;
                final IpLookup.Result compareResult = both;
                handler.post(new Runnable() {
                    @Override public void run() {
                        if (compare) {
                            renderCompareResult(compareResult, clean);
                        } else {
                            renderSearchResult(result, clean);
                        }
                    }
                });
            }
        }, "zn-ip-search").start();
    }

    private void renderSearchResult(IpLookup.Details details, String query) {
        if (searchResultBox == null) {
            return;
        }
        searchResultBox.removeAllViews();
        searchResultBox.setVisibility(View.VISIBLE);
        if (details == null) {
            TextView err = muted("Lookup failed \u2014 try again.");
            searchResultBox.addView(err, mw());
            return;
        }
        TextView ipLine = new TextView(this);
        ipLine.setText(details.ip);
        ipLine.setTextColor(Color.WHITE);
        ipLine.setTextSize(15);
        ipLine.setTypeface(Typeface.MONOSPACE);
        ipLine.setSingleLine(false);
        searchResultBox.addView(ipLine, mw());
        renderGeoDetailBlock(searchResultBox, details, "", "", "", "");
    }

    /** Hybrid mode: show the local DB result next to the live API result. */
    private void renderCompareResult(IpLookup.Result both, String query) {
        if (searchResultBox == null) {
            return;
        }
        searchResultBox.removeAllViews();
        searchResultBox.setVisibility(View.VISIBLE);
        if (both == null || (both.offline == null && both.live == null)) {
            searchResultBox.addView(muted("Lookup failed \u2014 try again."), mw());
            return;
        }
        addCompareBlock("On-device database", both.offline);
        addCompareBlock("Live API", both.live);
    }

    private void addCompareBlock(String title, IpLookup.Details d) {
        TextView head = new TextView(this);
        head.setText(title);
        head.setTextColor(0xFF9AA0A8);
        head.setTextSize(11);
        head.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        head.setPadding(0, dp(8), 0, dp(2));
        searchResultBox.addView(head, mw());
        if (d == null) {
            searchResultBox.addView(muted("No match"), mw());
            return;
        }
        renderGeoDetailBlock(searchResultBox, d, "", "", "", "");
    }

    private View buildProtocolCard() {
        LinearLayout card = softSection();
        card.addView(sectionTitle(getString(R.string.label_protocol), 0xFFE8EAED), mw());

        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        tabs.setPadding(0, dp(8), 0, dp(2));
        tabs.setClipChildren(false);
        tabs.setClipToPadding(false);
        for (int i = 0; i < PROTOCOLS.length; i++) {
            final int idx = i;
            int iconKind = PROTOCOL_ICONS[i];
            int iconColor = i == PROTO_TOR ? 0xFFC084FC : 0xFFE8EAED;
            final ImageView icon = Icons.of(this, iconKind, iconColor);
            final TextView label = new TextView(this);
            label.setText(PROTOCOLS[i]);
            label.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            label.setGravity(Gravity.CENTER);
            label.setSingleLine(true);
            label.setIncludeFontPadding(false);
            label.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));

            final int iconSizePx = dp(13);
            final int iconGapPx = dp(4);
            LinearLayout tab = new LinearLayout(this) {
                @Override
                protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
                    if (MeasureSpec.getMode(widthMeasureSpec) != MeasureSpec.UNSPECIFIED) {
                        int avail = MeasureSpec.getSize(widthMeasureSpec)
                            - getPaddingLeft() - getPaddingRight()
                            - iconSizePx - iconGapPx - dp(2);
                        fitTabLabel(label, avail, 12f, 8.5f);
                    }
                    super.onMeasure(widthMeasureSpec, heightMeasureSpec);
                }
            };
            tab.setOrientation(LinearLayout.HORIZONTAL);
            tab.setGravity(Gravity.CENTER);
            tab.setPadding(dp(4), dp(6), dp(4), dp(6));
            tab.setClickable(true);
            tab.setFocusable(true);
            LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(iconSizePx, iconSizePx);
            ilp.rightMargin = iconGapPx;
            tab.addView(icon, ilp);
            tab.addView(label, vw(), vw());
            tab.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { selectProtocol(idx); }
            });
            protocolTabs.add(tab);
            protocolTabLabels.add(label);
            protocolTabIcons.add(icon);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(36), 1f);
            if (i > 0) lp.leftMargin = dp(4);
            tabs.addView(tab, lp);
        }
        card.addView(tabs, mw());

        protocolBody = new LinearLayout(this);
        protocolBody.setOrientation(LinearLayout.VERTICAL);
        card.addView(protocolBody, mw());
        // Measure the Tor body once (it is the tallest) so WireGuard/Outline
        // reserve exactly the same space and the card never expands/contracts
        // when switching tabs. Tor uses WRAP_CONTENT to define the height;
        // the others are locked to it.
        torBodyHeightPx = measureTorBodyHeight();
        selectProtocol(protocolIndex);
        return card;
    }

    private void fitTabLabel(TextView label, int maxWidthPx, float maxSp, float minSp) {
        if (label == null || maxWidthPx <= 0 || label.getText() == null) return;
        String text = label.getText().toString();
        if (text.length() == 0) return;
        float sizeSp = maxSp;
        label.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
        while (sizeSp > minSp && label.getPaint().measureText(text) > maxWidthPx) {
            sizeSp -= 0.5f;
            label.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
        }
    }

    private int measureTorBodyHeight() {
        LinearLayout temp = new LinearLayout(this);
        temp.setOrientation(LinearLayout.VERTICAL);
        LinearLayout orig = protocolBody;
        protocolBody = temp;
        try {
            fillTorBody();
            int width = getResources().getDisplayMetrics().widthPixels - dp(32);
            int wSpec = View.MeasureSpec.makeMeasureSpec(Math.max(dp(200), width),
                View.MeasureSpec.EXACTLY);
            int hSpec = View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED);
            temp.measure(wSpec, hSpec);
            int h = temp.getMeasuredHeight();
            return h > 0 ? h : dp(232);
        } catch (Exception e) {
            return dp(232);
        } finally {
            protocolBody = orig;
            primaryConnectBtn = null;
        }
    }

    private void selectProtocol(int idx) {
        saveCurrentFields();
        protocolIndex = idx;
        prefs().edit().putInt("protocol_index", idx).commit();
        for (int i = 0; i < protocolTabs.size(); i++) {
            View tab = protocolTabs.get(i);
            TextView label = protocolTabLabels.get(i);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(dp(8));
            if (i == idx) {
                boolean tor = i == PROTO_TOR;
                bg.setColor(tor ? 0xFFA855F7 : 0xFFE8EAED);
                label.setTextColor(tor ? Color.WHITE : Color.BLACK);
                if (i < protocolTabIcons.size()) {
                    Icons.tint(protocolTabIcons.get(i), tor ? Color.WHITE : Color.BLACK);
                }
            } else {
                bg.setColor(0xFF1E2128);
                label.setTextColor(0xFFDDDDDD);
                if (i < protocolTabIcons.size()) {
                    Icons.tint(protocolTabIcons.get(i), i == PROTO_TOR ? 0xFFC084FC : 0xFFE8EAED);
                }
            }
            tab.setBackground(bg);
        }
        protocolBody.removeAllViews();
        profileInput = null;
        switch (idx) {
            case PROTO_TOR: fillTorBody(); break;
            case PROTO_WIREGUARD: fillWireGuardBody(); break;
            case PROTO_OUTLINE: fillOutlineBody(); break;
            default: fillTorBody(); break;
        }
        // Lock all three tabs to the Tor height (Tor itself stays WRAP so it
        // never clips; the others fill exactly that space).
        if (protocolBody != null) {
            ViewGroup.LayoutParams lp = protocolBody.getLayoutParams();
            if (lp == null) {
                lp = mw();
                protocolBody.setLayoutParams(lp);
            }
            int target = (idx == PROTO_TOR) ? ViewGroup.LayoutParams.WRAP_CONTENT
                : (torBodyHeightPx > 0 ? torBodyHeightPx
                : ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.height = target;
            // MATCH width always
            if (lp.width != ViewGroup.LayoutParams.MATCH_PARENT) {
                lp.width = ViewGroup.LayoutParams.MATCH_PARENT;
            }
            protocolBody.setLayoutParams(lp);
            if (idx == PROTO_TOR) {
                // Record the live Tor height (edge cases like missing lib are
                // taller) so the others match the real open-Tor size.
                protocolBody.post(new Runnable() {
                    @Override public void run() {
                        if (protocolBody != null && protocolBody.getHeight() > 0) {
                            torBodyHeightPx = protocolBody.getHeight();
                        }
                    }
                });
            }
        }
        updatePrimaryButton();
        if (progressBar != null) progressBar.setAccent(idx == PROTO_TOR);
        updateConnectionPill(activePhase, null);
        updateTorLayers();
        refitGlobeAfterLayout();
    }

    private void fillWireGuardBody() {
        ensureHiddenProfileInput(prefs().getString("wg_profile", ""));
        addProfileDropdown(ProfileStore.KIND_WG);
        addPrimaryConnect("Connect");
    }

    private void fillOutlineBody() {
        ensureHiddenProfileInput(prefs().getString("outline_key", ""));
        addProfileDropdown(ProfileStore.KIND_OUTLINE);
        addPrimaryConnect("Connect");
    }

    private void ensureHiddenProfileInput(String initial) {
        profileInput = new EditText(this);
        profileInput.setVisibility(View.GONE);
        if (initial != null) profileInput.setText(initial);
        protocolBody.addView(profileInput, 0, 0);
    }

    private void addProfileDropdown(final String kind) {
        currentProfileKind = kind;
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams rowLp = mw();
        rowLp.topMargin = dp(10);
        row.setLayoutParams(rowLp);

        LinearLayout drop = new LinearLayout(this);
        drop.setOrientation(LinearLayout.HORIZONTAL);
        drop.setGravity(Gravity.CENTER_VERTICAL);
        drop.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable bg = squircle(dp(10), 0xFF14181E);
        bg.setStroke(dp(1), 0x2AFFFFFF);
        drop.setBackground(bg);
        drop.setClickable(true);
        drop.setFocusable(true);

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setGravity(Gravity.CENTER_VERTICAL);

        profileDropdownLabel = new TextView(this);
        profileDropdownLabel.setTextColor(Color.WHITE);
        profileDropdownLabel.setTextSize(14);
        profileDropdownLabel.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        profileDropdownLabel.setSingleLine(true);
        profileDropdownLabel.setEllipsize(TextUtils.TruncateAt.END);
        profileDropdownLabel.setIncludeFontPadding(false);
        profileDropdownLabel.setGravity(Gravity.CENTER_VERTICAL);
        texts.addView(profileDropdownLabel, mw());

        LinearLayout subRow = new LinearLayout(this);
        subRow.setOrientation(LinearLayout.HORIZONTAL);
        subRow.setGravity(Gravity.CENTER_VERTICAL);
        profileDropdownSpin = new RoundSpinnerView(this);
        profileDropdownSpin.setVisibility(View.GONE);
        LinearLayout.LayoutParams spinLp = new LinearLayout.LayoutParams(dp(12), dp(12));
        spinLp.rightMargin = dp(6);
        subRow.addView(profileDropdownSpin, spinLp);
        profileDropdownSub = new TextView(this);
        profileDropdownSub.setTextColor(0xFF8A9098);
        profileDropdownSub.setTextSize(11);
        profileDropdownSub.setSingleLine(true);
        profileDropdownSub.setEllipsize(TextUtils.TruncateAt.END);
        profileDropdownSub.setIncludeFontPadding(false);
        profileDropdownSub.setGravity(Gravity.CENTER_VERTICAL);
        subRow.addView(profileDropdownSub, new LinearLayout.LayoutParams(0, vw(), 1f));
        // Hidden while there is no second line — an empty text row still takes
        // a line's height and pushes the title off the vertical centre.
        subRow.setVisibility(View.GONE);
        profileDropdownSubRow = subRow;
        texts.addView(subRow, mw());

        profileDropdownIp = new TextView(this);
        profileDropdownIp.setTextColor(0xFF6B7178);
        profileDropdownIp.setTextSize(10);
        profileDropdownIp.setTypeface(Typeface.MONOSPACE);
        profileDropdownIp.setSingleLine(true);
        profileDropdownIp.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        profileDropdownIp.setVisibility(View.GONE);
        texts.addView(profileDropdownIp, mw());

        drop.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));

        dropdownChevron = slimChevronView();
        LinearLayout.LayoutParams chevLp = new LinearLayout.LayoutParams(dp(18), dp(18));
        chevLp.leftMargin = dp(8);
        drop.addView(dropdownChevron, chevLp);

        drop.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showProfileMenu(drop, kind); }
        });
        profileDropdownRow = drop;
        row.addView(drop, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button add = accentButton("+");
        add.setTextSize(20);
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showAddConnectionDialog(kind); }
        });
        LinearLayout.LayoutParams addLp = new LinearLayout.LayoutParams(dp(44), dp(44));
        addLp.leftMargin = dp(8);
        row.addView(add, addLp);
        protocolBody.addView(row, rowLp);
        restoreSelectedProfile(kind);
        refreshProfileDropdownLabel(kind);
    }

    private void restoreSelectedProfile(String kind) {
        String savedId = prefs().getString("selected_" + kind, selectedProfileId);
        ProfileStore.Profile pick = null;
        if (savedId != null && savedId.length() > 0) {
            ProfileStore.Profile p = ProfileStore.get(this, savedId);
            if (p != null && kind.equals(p.kind)) pick = p;
        }
        if (pick == null) {
            java.util.List<ProfileStore.Profile> list = ProfileStore.list(this, kind);
            if (!list.isEmpty()) pick = list.get(0);
        }
        if (pick != null) {
            applySavedProfile(pick, false);
        } else {
            selectedProfileId = "";
        }
    }

    private void refreshProfileDropdownLabel(String kind) {
        if (profileDropdownLabel == null) return;
        ProfileStore.Profile p = ProfileStore.get(this, selectedProfileId);
        if (p != null && kind.equals(p.kind)) {
            profileDropdownLabel.setText(profileTitle(p));
            profileDropdownLabel.setTextColor(Color.WHITE);
            bindProfileMeta(p, kind, profileDropdownSub, profileDropdownIp, profileDropdownSpin);
        } else {
            java.util.List<ProfileStore.Profile> list = ProfileStore.list(this, kind);
            if (list.isEmpty()) {
                profileDropdownLabel.setText("Add a " + kindLabel(kind) + " connection");
                profileDropdownLabel.setTextColor(0xFF888888);
            } else {
                profileDropdownLabel.setText("Select connection");
                profileDropdownLabel.setTextColor(0xFFAAAAAA);
            }
            if (profileDropdownSub != null) profileDropdownSub.setText("");
            setProfileSubRowVisible(false);
            if (profileDropdownIp != null) {
                profileDropdownIp.setText("");
                profileDropdownIp.setVisibility(View.GONE);
            }
            if (profileDropdownSpin != null) profileDropdownSpin.setVisibility(View.GONE);
        }
    }

    private void bindProfileMeta(
        ProfileStore.Profile p,
        String kind,
        TextView sub,
        TextView ipView,
        View spin
    ) {
        if (p == null) return;
        boolean locating = locatingProfileIds.contains(p.id);
        String loc = p.locationLabel();
        if (sub != null) {
            if (locating && loc.length() == 0) {
                sub.setText("Looking up location…");
            } else if (loc.length() > 0) {
                sub.setText(loc);
            } else if (p.host != null && p.host.length() > 0) {
                sub.setText(p.host);
            } else {
                sub.setText("");
            }
            if (sub == profileDropdownSub) {
                setProfileSubRowVisible(sub.getText().length() > 0);
            }
        }
        if (spin != null) {
            spin.setVisibility(locating ? View.VISIBLE : View.GONE);
        }
        if (ipView != null) {
            if (ProfileStore.showsEndpointIp(kind)) {
                String ips = ProfileStore.formatEndpointIps(p.resolvedIp, p.resolvedIp6);
                if (ips.length() > 0) {
                    ipView.setText(ips);
                    ipView.setVisibility(View.VISIBLE);
                } else {
                    ipView.setText("");
                    ipView.setVisibility(View.GONE);
                }
            } else {
                ipView.setText("");
                ipView.setVisibility(View.GONE);
            }
        }
    }

    private void setProfileSubRowVisible(boolean visible) {
        if (profileDropdownSubRow == null) return;
        profileDropdownSubRow.setVisibility(visible ? View.VISIBLE : View.GONE);
    }

    View slimChevronView() {
        final float density = getResources().getDisplayMetrics().density;
        return new View(this) {
            private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
            private final Path path = new Path();
            {
                paint.setColor(0xFFE8EAED);
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(Math.max(1.75f, density * 1.35f));
                paint.setStrokeCap(Paint.Cap.BUTT);
                paint.setStrokeJoin(Paint.Join.MITER);
            }
            @Override protected void onDraw(Canvas c) {
                float w = getWidth();
                float h = getHeight();
                float cx = w * 0.5f;
                float cy = h * 0.52f;
                float hw = w * 0.30f;
                float hh = h * 0.16f;
                path.reset();
                path.moveTo(cx - hw, cy - hh);
                path.lineTo(cx, cy + hh);
                path.lineTo(cx + hw, cy - hh);
                c.drawPath(path, paint);
            }
        };
    }

    /** Minimal straight-line tick: two diagonals at right angles, no curve. */
    private View angledTickView(final int color) {
        final float density = getResources().getDisplayMetrics().density;
        return new View(this) {
            private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
            private final Path path = new Path();
            {
                paint.setColor(color);
                paint.setStyle(Paint.Style.STROKE);
                paint.setStrokeWidth(Math.max(2f, density * 1.7f));
                paint.setStrokeCap(Paint.Cap.BUTT);
                paint.setStrokeJoin(Paint.Join.MITER);
            }
            @Override protected void onDraw(Canvas c) {
                float w = getWidth();
                float h = getHeight();
                float baseX = w * 0.22f;
                float baseY = h * 0.55f;
                float kneeX = w * 0.43f;
                float kneeY = h * 0.76f;
                float tipX = w * 0.80f;
                float tipY = h * 0.20f;
                path.reset();
                path.moveTo(baseX, baseY);
                path.lineTo(kneeX, kneeY);
                path.lineTo(tipX, tipY);
                c.drawPath(path, paint);
            }
        };
    }

    private void showProfileMenu(final View anchor, final String kind) {
        if (profileMenuWindow != null && profileMenuWindow.isShowing()) {
            profileMenuWindow.dismiss();
            return;
        }

        LinearLayout menu = new LinearLayout(this);
        menu.setOrientation(LinearLayout.VERTICAL);
        menu.setPadding(dp(6), dp(6), dp(6), dp(6));
        GradientDrawable bg = squircle(dp(10), 0xF012151A);
        bg.setStroke(dp(1), 0x2AFFFFFF);
        menu.setBackground(bg);

        final LinearLayout items = new LinearLayout(this);
        items.setOrientation(LinearLayout.VERTICAL);
        // Leave right clearance for the read-only scrollbar without crowding Edit/Delete.
        items.setPadding(0, 0, dp(12), 0);

        // Show at most five saved connections at a time; the rest scroll.
        int rowH = ProfileStore.showsEndpointIp(kind) ? dp(56) : dp(46);
        int rows = Math.min(5, Math.max(1, ProfileStore.list(this, kind).size()));
        int listHeight = Math.min(rows * (rowH + dp(2)) + dp(4),
            Math.max(dp(80), getResources().getDisplayMetrics().heightPixels / 3));

        SleekScrollView scroller = new SleekScrollView(this);
        scroller.addView(items, new ScrollView.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ));
        // Weight=1 guarantees scroller always fills the exact space above Add connection.
        menu.addView(scroller, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        ));

        View addMore = addConnectionButton(new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (profileMenuWindow != null) profileMenuWindow.dismiss();
                showAddConnectionDialog(kind);
            }
        });
        LinearLayout.LayoutParams alp = mw(dp(46));
        alp.topMargin = dp(6);
        menu.addView(addMore, alp);

        int width = anchor.getWidth() > 0 ? anchor.getWidth() : dp(280);
        final PopupWindow pw = new PopupWindow(
            menu, width, ViewGroup.LayoutParams.WRAP_CONTENT, true
        );
        pw.setOutsideTouchable(true);
        pw.setFocusable(true);
        pw.setTouchable(true);
        pw.setElevation(dp(16));
        pw.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        pw.setOnDismissListener(new PopupWindow.OnDismissListener() {
            @Override public void onDismiss() {
                profileMenuWindow = null;
                profileMenuAnchor = null;
                if (dropdownChevron != null) {
                    dropdownChevron.animate().rotation(0f).setDuration(160).start();
                }
            }
        });

        fillProfileMenuItems(items, scroller, kind, pw);
        profileMenuWindow = pw;
        profileMenuAnchor = anchor;
        if (dropdownChevron != null) {
            dropdownChevron.animate().rotation(180f).setDuration(160).start();
        }
        profileMenuOpenedDown = showPopupSmart(
            pw, anchor, dp(12) + listHeight + dp(46) + dp(6));
    }

    private void fillProfileMenuItems(
        final LinearLayout items,
        final ScrollView scroller,
        final String kind,
        final PopupWindow pw
    ) {
        if (!deletingProfileIds.isEmpty()) return;
        int scrollY = scroller.getScrollY();
        items.removeAllViews();
        java.util.List<ProfileStore.Profile> list = ProfileStore.list(this, kind);
        if (list.isEmpty()) {
            TextView empty = muted("No saved connections yet");
            empty.setPadding(dp(14), dp(12), dp(14), dp(12));
            items.addView(empty, mw());
        }
        final boolean showIp = ProfileStore.showsEndpointIp(kind);
        // Compact rows: five fit comfortably even with the IP line.
        final int rowH = showIp ? dp(56) : dp(46);
        for (final ProfileStore.Profile p : list) {
            boolean needIp = showIp
                && (p.resolvedIp == null || p.resolvedIp.length() == 0)
                && (p.resolvedIp6 == null || p.resolvedIp6.length() == 0);
            if (!p.hasLocation() || needIp) {
                enrichProfileLocation(p.id, kind, items, scroller, pw);
            }
            final LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.HORIZONTAL);
            item.setGravity(Gravity.CENTER_VERTICAL);
            item.setPadding(dp(8), dp(3), dp(3), dp(3));
            item.setMinimumHeight(rowH);
            boolean sel = p.id.equals(selectedProfileId);
            GradientDrawable ibg = new GradientDrawable();
            ibg.setCornerRadius(dp(10));
            ibg.setColor(sel ? 0xFF102018 : Color.TRANSPARENT);
            item.setBackground(ibg);

            LinearLayout names = new LinearLayout(this);
            names.setOrientation(LinearLayout.VERTICAL);
            names.setGravity(Gravity.CENTER_VERTICAL);

            TextView name = new TextView(this);
            name.setText(profileTitle(p));
            name.setTextColor(sel ? 0xFFE8EAED : Color.WHITE);
            name.setTextSize(13);
            name.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            name.setSingleLine(true);
            name.setEllipsize(TextUtils.TruncateAt.END);
            name.setIncludeFontPadding(false);
            names.addView(name, mw());

            LinearLayout subRow = new LinearLayout(this);
            subRow.setOrientation(LinearLayout.HORIZONTAL);
            subRow.setGravity(Gravity.CENTER_VERTICAL);
            View spin = new RoundSpinnerView(this);
            LinearLayout.LayoutParams spinLp = new LinearLayout.LayoutParams(dp(12), dp(12));
            spinLp.rightMargin = dp(6);
            subRow.addView(spin, spinLp);
            TextView sub = new TextView(this);
            sub.setTextColor(0xFF8A9098);
            sub.setTextSize(11);
            sub.setSingleLine(true);
            sub.setEllipsize(TextUtils.TruncateAt.END);
            sub.setIncludeFontPadding(false);
            subRow.addView(sub, new LinearLayout.LayoutParams(0, vw(), 1f));
            names.addView(subRow, mw());

            TextView ipLine = new TextView(this);
            ipLine.setTextColor(0xFF6B7178);
            ipLine.setTextSize(10);
            ipLine.setTypeface(Typeface.MONOSPACE);
            ipLine.setSingleLine(true);
            ipLine.setEllipsize(TextUtils.TruncateAt.MIDDLE);
            ipLine.setIncludeFontPadding(false);
            names.addView(ipLine, mw());
            bindProfileMeta(p, kind, sub, ipLine, spin);
            item.addView(names, new LinearLayout.LayoutParams(0, vw(), 1f));
            item.setDescendantFocusability(ViewGroup.FOCUS_AFTER_DESCENDANTS);
            item.setClickable(false);
            item.setFocusable(false);

            final ProfileStore.Profile profile = p;
            names.setClickable(true);
            names.setFocusable(true);
            names.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (pw != null) pw.dismiss();
                    applySavedProfile(profile, true);
                    refreshProfileDropdownLabel(kind);
                }
            });

            View edit = profileActionButton(Icons.EDIT, "Edit", 0xFFE8EAED, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (pw != null) pw.dismiss();
                    handler.post(new Runnable() {
                        @Override public void run() {
                            showConnectionDialog(kind, profile);
                        }
                    });
                }
            });
            LinearLayout.LayoutParams elp = new LinearLayout.LayoutParams(dp(32), dp(32));
            elp.leftMargin = dp(2);
            item.addView(edit, elp);

            View del = profileActionButton(Icons.CLOSE, "Delete " + profile.name, Color.WHITE, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (!deletingProfileIds.add(profile.id)) return;
                    disableProfileRow(item);
                    boolean pending = pendingVpn != null && profile.id.equals(pendingVpn.profileId)
                        && kind.equals(pendingVpn.kind);
                    if (pending) {
                        connectionGeneration.incrementAndGet();
                        pendingVpn = null;
                        connecting = false;
                    }
                    ZeroNodeVpnService.cancelProfile(profile.id, kind);
                    try {
                        ProfileStore.delete(MainActivity.this, profile.id);
                    } catch (IllegalStateException e) {
                        setNotice(e.getMessage());
                    }
                    if (profile.id.equals(selectedProfileId)) {
                        selectedProfileId = "";
                        if (profileInput != null) profileInput.setText("");
                        restoreSelectedProfile(kind);
                    }
                    refreshProfileDropdownLabel(kind);
                    item.animate().translationX(-Math.max(item.getWidth(), dp(240))).alpha(0f)
                        .setDuration(220).setInterpolator(new android.view.animation.DecelerateInterpolator())
                        .withEndAction(new Runnable() {
                            @Override public void run() {
                                deletingProfileIds.remove(profile.id);
                                items.removeView(item);
                                if (pw != null && pw.isShowing()) fillProfileMenuItems(items, scroller, kind, pw);
                            }
                        }).start();
                }
            });
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(dp(32), dp(32));
            item.addView(del, dlp);
            LinearLayout.LayoutParams ilp = mw();
            ilp.topMargin = dp(1);
            items.addView(item, ilp);
        }

        int visible = Math.min(5, Math.max(1, list.size()));
        int maxH = Math.min(visible * (rowH + dp(2)) + dp(4),
            Math.max(dp(80), getResources().getDisplayMetrics().heightPixels / 3));
        final int restoreScrollY = scrollY;
        scroller.post(new Runnable() {
            @Override public void run() {
                scroller.scrollTo(0, restoreScrollY);
                scroller.invalidate();
            }
        });
        if (pw != null && pw.isShowing()) {
            int newHeight = dp(12) + maxH + dp(46) + dp(6);
            int targetH = clampPopupHeightForDirection(profileMenuAnchor, newHeight, profileMenuOpenedDown);
            if (targetH != pw.getHeight()) {
                if (profileMenuOpenedDown || profileMenuAnchor == null) {
                    pw.update(pw.getWidth(), targetH);
                } else {
                    pw.update(profileMenuAnchor, 0, -(profileMenuAnchor.getHeight() + targetH + dp(6)),
                        pw.getWidth(), targetH);
                }
            }
        }
    }

    private static void disableProfileRow(View view) {
        view.setEnabled(false);
        view.setClickable(false);
        view.setFocusable(false);
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) disableProfileRow(group.getChildAt(i));
        }
    }

    private void showAddConnectionDialog(final String kind) {
        showConnectionDialog(kind, null);
    }

    private void showConnectionDialog(final String kind, final ProfileStore.Profile existing) {
        final boolean editing = existing != null;
        final String existingId = editing ? existing.id : null;
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(20), dp(8), dp(20), dp(4));

        TextView hint = muted(addHintFor(kind));
        hint.setTextSize(12);
        layout.addView(hint, mw());

        final EditText nameField = singleLine("Connection name");
        nameField.setMinHeight(dp(44));
        if (editing && existing.name != null) nameField.setText(existing.name);
        // Explicit params: mw() alone would discard the factory margins and
        // the content box's fixed height (the old spacing/height bug).
        LinearLayout.LayoutParams nameLp = mw();
        nameLp.topMargin = dp(8);
        nameLp.bottomMargin = dp(10);
        layout.addView(nameField, nameLp);

        final EditText content = scrollableProfile(addContentHint(kind), 7);
        addDialogContent = content;
        if (editing && existing.content != null) content.setText(existing.content);
        // Content box 10% taller than before (160dp -> 176dp), 10dp clear of
        // the connection-name field above it.
        View contentWrap = wrapScrollable(content, dp(176));
        layout.addView(contentWrap, mw(dp(176)));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setPadding(0, dp(8), 0, 0);
        Button importBtn = compactButton("Import file", new View.OnClickListener() {
            @Override public void onClick(View v) {
                pickImport(importKeyFor(kind));
            }
        });
        Button pasteBtn = compactButton("Paste", new View.OnClickListener() {
            @Override public void onClick(View v) { pasteInto(content); }
        });
        actions.addView(importBtn, new LinearLayout.LayoutParams(0, dp(38), 1f));
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(0, dp(38), 1f);
        plp.leftMargin = dp(8);
        actions.addView(pasteBtn, plp);
        layout.addView(actions, mw());

        final EditText userField;
        final EditText passField;
        userField = null;
        passField = null;

        AlertDialog dialog = new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
            .setTitle((editing ? "Edit " : "Add ") + kindLabel(kind))
            .setView(layout)
            .setPositiveButton("Save", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface d, int which) {
                    String body = textOf(content).trim();
                    if (body.isEmpty()) {
                        setNotice("Paste or import a profile first.");
                        return;
                    }
                    String user = userField != null ? textOf(userField).trim() : "";
                    String pass = passField != null ? textOf(passField) : "";
                    String id = editing ? existingId : null;
                    ProfileStore.Profile p = ProfileStore.save(
                        MainActivity.this, id, kind,
                        nameField.getText().toString(),
                        body, user, pass, ""
                    );
                    if (p == null) {
                        setNotice("This connection was deleted.");
                        return;
                    }
                    if (p == null) {
                        setNotice("This connection was deleted.");
                        return;
                    }
                    attemptedProfileIds.remove(p.id);
                    applySavedProfile(p, true);
                    refreshProfileDropdownLabel(kind);
                    setNotice((editing ? "Updated " : "Saved ") + p.name);
                    enrichProfileLocation(p.id, kind, null, null, null);
                }
            })
            .setNegativeButton(R.string.dialog_cancel, null)
            .create();
        dialog.setOnDismissListener(new DialogInterface.OnDismissListener() {
            @Override public void onDismiss(DialogInterface d) { addDialogContent = null; }
        });
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawable(darkDialogBackground());
        }
        dialog.show();
        polishDialogButtons(dialog);
    }

    private String profileTitle(ProfileStore.Profile p) {
        if (p == null) return "";
        String flag = countryFlag(p.countryCode);
        if (p.countryCode != null && p.countryCode.length() == 2 && !"◎".equals(flag)) {
            return flag + "  " + p.name;
        }
        return p.name != null ? p.name : "";
    }

    private View slimPencilView() {
        return new PencilEditView(this);
    }

    /**
     * Windows-parity: resolve the profile remote/endpoint and tag it with
     * country + city (WireGuard, Outline/Shadowsocks).
     */
    private void enrichProfileLocation(
        final String profileId,
        final String kind,
        final LinearLayout items,
        final ScrollView scroller,
        final PopupWindow pw
    ) {
        if (profileId == null || profileId.length() == 0) return;
        if (attemptedProfileIds.contains(profileId) || !locatingProfileIds.add(profileId)) return;
        attemptedProfileIds.add(profileId);
        refreshProfileDropdownLabel(kind);
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    ProfileStore.Profile p = ProfileStore.get(MainActivity.this, profileId);
                    if (p == null) {
                        finishLocate(profileId, kind, items, scroller, pw, false);
                        return;
                    }
                    String host = p.host;
                    if (host == null || host.length() == 0) {
                        host = ProfileStore.extractHost(p.kind, p.content);
                    }
                    if (host == null || host.length() == 0) {
                        finishLocate(profileId, kind, items, scroller, pw, false);
                        return;
                    }
                    String v4 = "";
                    String v6 = "";
                    if (looksLikeIp(host)) {
                        if (host.contains(":")) v6 = host;
                        else v4 = host;
                    } else {
                        InetAddress[] addrs = InetAddress.getAllByName(host);
                        if (addrs != null) {
                            for (int i = 0; i < addrs.length; i++) {
                                if (addrs[i] == null) continue;
                                String a = addrs[i].getHostAddress();
                                if (a == null || a.length() == 0) continue;
                                if (a.indexOf(':') >= 0 && v6.length() == 0) v6 = a;
                                else if (a.indexOf(':') < 0 && v4.length() == 0) v4 = a;
                            }
                        }
                    }
                    String geo = reverseGeoForIp(v4.length() > 0 ? v4 : v6, false);
                    String country = p.country;
                    String cc = p.countryCode;
                    String city = p.city;
                    double lat = p.lat;
                    double lon = p.lon;
                    if (geo != null && geo.startsWith("OK")) {
                        Map<String, String> kv = parseKV(geo);
                        country = nz(kv.get("country"));
                        cc = nz(kv.get("country_code"));
                        city = nz(kv.get("city"));
                        try { lat = Double.parseDouble(nz(kv.get("lat"))); } catch (Exception ignored) {}
                        try { lon = Double.parseDouble(nz(kv.get("lon"))); } catch (Exception ignored) {}
                        String geoResolved = nz(kv.get("ip"));
                        if (geoResolved.length() > 0 && geoResolved.indexOf(':') < 0) v4 = geoResolved;
                    }
                    if (v4.length() == 0 && v6.length() == 0 && !p.hasLocation()) {
                        finishLocate(profileId, kind, items, scroller, pw, false);
                        return;
                    }
                    ProfileStore.updateLocation(
                        MainActivity.this, profileId, p.content, country, cc, city, lat, lon, v4, v6
                    );
                    finishLocate(profileId, kind, items, scroller, pw, true);
                } catch (Exception e) {
                    Log.w("ZeroNode", "profile geo: " + e.getMessage());
                    finishLocate(profileId, kind, items, scroller, pw, false);
                }
            }
        }, "zn-profile-geo").start();
    }

    private void finishLocate(
        final String profileId,
        final String kind,
        final LinearLayout items,
        final ScrollView scroller,
        final PopupWindow pw,
        final boolean announce
    ) {
        handler.post(new Runnable() {
            @Override public void run() {
                locatingProfileIds.remove(profileId);
                if (isFinishing()) return;
                refreshProfileDropdownLabel(kind);
                if (items != null && pw != null && pw.isShowing()) {
                    fillProfileMenuItems(items, scroller, kind, pw);
                }
                if (!announce) return;
                ProfileStore.Profile now = ProfileStore.get(MainActivity.this, profileId);
                if (now != null && now.hasLocation()) {
                    String loc = now.locationLabel();
                    if (loc.length() > 0) {
                        setNotice(kindLabel(now.kind) + " · " + loc);
                    }
                }
            }
        });
    }

    private static String addHintFor(String kind) {
        if (ProfileStore.KIND_WG.equals(kind)) {
            return "Paste a WireGuard .conf or import a file.";
        }
        return "Paste an ss:// or Outline access key.";
    }

    private static String addContentHint(String kind) {
        if (ProfileStore.KIND_WG.equals(kind)) return "Paste WireGuard .conf";
        return "Paste ss:// or Outline key";
    }

    private static String importKeyFor(String kind) {
        if (ProfileStore.KIND_OUTLINE.equals(kind)) return "outline";
        return "wg";
    }

    private GradientDrawable darkDialogBackground() {
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(12));
        bg.setColor(0xFF12151A);
        bg.setStroke(dp(1), 0x2AFFFFFF);
        return bg;
    }

    private void polishDialogButtons(AlertDialog dialog) {
        Button pos = dialog.getButton(DialogInterface.BUTTON_POSITIVE);
        Button neg = dialog.getButton(DialogInterface.BUTTON_NEGATIVE);
        if (pos != null) {
            pos.setAllCaps(false);
            pos.setTextColor(0xFFE8EAED);
        }
        if (neg != null) {
            neg.setAllCaps(false);
            neg.setTextColor(0xFFAAAAAA);
        }
    }

    /** Rounded-square shape: the corner radius stays under half the height. */
    private GradientDrawable squircle(int radiusPx, int fillColor) {
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.RECTANGLE);
        bg.setCornerRadius(radiusPx);
        bg.setColor(fillColor);
        return bg;
    }

    private GradientDrawable roundRect(int color, int radiusPx, int strokeColor, int strokeW) {
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(radiusPx);
        g.setColor(color);
        if (strokeW > 0) g.setStroke(strokeW, strokeColor);
        return g;
    }

    /** Simple pressed-state highlight (no ripple): lightens while touched. */
    android.graphics.drawable.StateListDrawable pressable(
        int normal, int pressed, int radiusPx, int strokeColor, int strokeW
    ) {
        android.graphics.drawable.StateListDrawable s =
            new android.graphics.drawable.StateListDrawable();
        s.addState(new int[]{android.R.attr.state_pressed},
            roundRect(pressed, radiusPx, strokeColor, strokeW));
        s.addState(new int[]{}, roundRect(normal, radiusPx, strokeColor, strokeW));
        return s;
    }

    /**
     * Open a popup under the anchor, or above it when the list would run past
     * the bottom of the screen, capped to the room that is actually free.
     *
     * @return {@code true} when opened below the anchor, {@code false} when above
     */
    private boolean showPopupSmart(PopupWindow popup, View anchor, int contentHeightPx) {
        // Measure the anchor's actual on-screen rect. contentHeightPx is the
        // VISIBLE (capped) popup height, not the full expanded list: open
        // downward whenever that visible height fits below the anchor, and
        // only flip upward when it genuinely does not fit below.
        android.graphics.Rect rect = new android.graphics.Rect();
        boolean visible = anchor.getGlobalVisibleRect(rect);
        int[] loc = new int[2];
        anchor.getLocationOnScreen(loc);
        int anchorTop = visible ? rect.top : loc[1];
        int anchorBottom = visible ? rect.bottom : loc[1] + anchor.getHeight();
        int screenH = getResources().getDisplayMetrics().heightPixels;
        int gap = dp(6);
        int below = screenH - anchorBottom - gap - dp(8);
        int above = anchorTop - statusBarInsetPx() - gap - dp(8);
        boolean down;
        int height;
        if (below >= contentHeightPx) {
            down = true;
            height = contentHeightPx;
        } else if (above >= contentHeightPx) {
            down = false;
            height = contentHeightPx;
        } else if (below >= above) {
            down = true;
            height = Math.max(dp(100), below);
        } else {
            down = false;
            height = Math.max(dp(100), above);
        }
        height = Math.min(height, screenH - dp(16));
        popup.setHeight(height);
        if (down) {
            popup.showAsDropDown(anchor, 0, gap);
        } else {
            popup.showAsDropDown(anchor, 0, -(anchor.getHeight() + height + gap));
        }
        return down;
    }

    private int clampPopupHeightForDirection(View anchor, int desiredHeightPx, boolean down) {
        int screenH = getResources().getDisplayMetrics().heightPixels;
        if (anchor == null) return Math.min(desiredHeightPx, screenH - dp(16));
        android.graphics.Rect rect = new android.graphics.Rect();
        boolean visible = anchor.getGlobalVisibleRect(rect);
        int[] loc = new int[2];
        anchor.getLocationOnScreen(loc);
        int anchorTop = visible ? rect.top : loc[1];
        int anchorBottom = visible ? rect.bottom : loc[1] + anchor.getHeight();
        int gap = dp(6);
        int avail = down
            ? (screenH - anchorBottom - gap - dp(8))
            : (anchorTop - statusBarInsetPx() - gap - dp(8));
        int cap = Math.max(dp(100), avail);
        return Math.min(Math.min(desiredHeightPx, cap), screenH - dp(16));
    }

    private void applySavedProfile(ProfileStore.Profile p, boolean announce) {
        if (p == null) return;
        p = ProfileStore.get(this, p.id);
        if (p == null) return;
        selectedProfileId = p.id;
        prefs().edit().putString("selected_" + p.kind, p.id).commit();
        if (profileInput != null) profileInput.setText(p.content != null ? p.content : "");
        if (ProfileStore.KIND_WG.equals(p.kind)) {
            prefs().edit().putString("wg_profile", p.content != null ? p.content : "").commit();
        } else if (ProfileStore.KIND_OUTLINE.equals(p.kind)) {
            prefs().edit().putString("outline_key", p.content != null ? p.content : "").commit();
        }
        refreshProfileDropdownLabel(p.kind);
        boolean needIp = ProfileStore.showsEndpointIp(p.kind)
            && (p.resolvedIp == null || p.resolvedIp.length() == 0)
            && (p.resolvedIp6 == null || p.resolvedIp6.length() == 0);
        attemptedProfileIds.remove(p.id);
        if (!p.hasLocation() || needIp) {
            enrichProfileLocation(p.id, p.kind, null, null, null);
        }
        if (announce) setNotice("Selected " + p.name);
    }

    private String activeConfigText() {
        String t = textOf(profileInput).trim();
        if (t.length() > 0) return t;
        ProfileStore.Profile p = ProfileStore.get(this, selectedProfileId);
        if (p != null && p.content != null && p.content.trim().length() > 0) {
            return p.content.trim();
        }
        return "";
    }

    private void saveNamedProfile(
        final String kind, final String content, final String user,
        final String password, final String host
    ) {
        if (content == null || content.trim().isEmpty()) {
            setNotice("Nothing to save — paste or import a profile first.");
            return;
        }
        final EditText nameField = singleLine("Profile name");
        nameField.setText(ProfileStore.defaultName(kind, content, host));
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
            .setTitle("Save profile")
            .setView(nameField)
            .setPositiveButton("Save", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    ProfileStore.Profile p = ProfileStore.save(
                        MainActivity.this,
                        selectedProfileId.length() > 0 ? selectedProfileId : null,
                        kind,
                        nameField.getText().toString(),
                        content,
                        user,
                        password,
                        host
                    );
                    if (p == null) return;
                    selectedProfileId = p.id;
                    if (ProfileStore.KIND_WG.equals(kind)) {
                        prefs().edit().putString("wg_profile", content).commit();
                    } else if (ProfileStore.KIND_OUTLINE.equals(kind)) {
                        prefs().edit().putString("outline_key", content).commit();
                    }
                    applySavedProfile(p, false);
                    setNotice("Saved profile: " + p.name);
                }
            })
            .setNegativeButton(R.string.dialog_cancel, null)
            .show();
    }

    private static String kindLabel(String kind) {
        if (ProfileStore.KIND_WG.equals(kind)) return "WireGuard";
        if (ProfileStore.KIND_OUTLINE.equals(kind)) return "Outline";
        return kind != null ? kind : "";
    }

    private void fillTorBody() {
        // The protocol tab already carries the Tor mark and label, so the body
        // starts straight at the exit-country control.
        if (!TorBundle.isTorSupported() || !TorBundle.libTorPresent(this)) {
            protocolBody.addView(muted(getString(R.string.tor_arm64_only)), mw());
        }
        TextView torHint = muted(torSocksUp
            ? ("Tor SOCKS" + (torSocksPort > 0 ? (" :" + torSocksPort) : "")
                + (vpnActive ? " · system tunnel on" : " · starting tunnel…"))
            : "Tor idle");
        LinearLayout.LayoutParams hintLp = mw();
        hintLp.topMargin = dp(6);
        protocolBody.addView(torHint, hintLp);
        addTorCountryDropdown();

        LinearLayout bridgeRow = new LinearLayout(this);
        bridgeRow.setOrientation(LinearLayout.HORIZONTAL);
        bridgeRow.setGravity(Gravity.CENTER_VERTICAL);
        bridgeRow.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable bbg = new GradientDrawable();
        bbg.setCornerRadius(dp(10));
        bbg.setColor(0xFF18141F);
        bbg.setStroke(dp(1), 0x44A855F7);
        bridgeRow.setBackground(bbg);
        ImageView bIcon = Icons.of(this, Icons.TOR, 0xFFC084FC);
        LinearLayout.LayoutParams bilp = new LinearLayout.LayoutParams(dp(18), dp(18));
        bilp.rightMargin = dp(10);
        bridgeRow.addView(bIcon, bilp);
        LinearLayout bTexts = new LinearLayout(this);
        bTexts.setOrientation(LinearLayout.VERTICAL);
        TextView bTitle = new TextView(this);
        bTitle.setText("Bridges");
        bTitle.setTextColor(0xFFE9D5FF);
        bTitle.setTextSize(14);
        bTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        bTexts.addView(bTitle, mw());
        TextView bSub = new TextView(this);
        bSub.setText(BridgeStore.summary(this));
        bSub.setTextColor(0xFF9AA3AD);
        bSub.setTextSize(12);
        bTexts.addView(bSub, mw());
        bridgeRow.addView(bTexts, new LinearLayout.LayoutParams(0, vw(), 1f));
        bridgeRow.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openSettings("bridges"); }
        });
        LinearLayout.LayoutParams brlp = mw();
        brlp.topMargin = dp(10);
        protocolBody.addView(bridgeRow, brlp);

        primaryConnectBtn = actionBtn("Connect Tor", new View.OnClickListener() {
            @Override public void onClick(View v) { onPrimaryConnectClick(); }
        });
        styleButton(primaryConnectBtn, "Connect Tor", 0xFFA855F7, Color.WHITE);
        stylePrimaryConnect(primaryConnectBtn);
        LinearLayout.LayoutParams clp = mw(dp(54));
        clp.topMargin = dp(12);
        protocolBody.addView(primaryConnectBtn, clp);
        updatePrimaryButton();
    }

    /**
     * Tor layers overlay on the top of the map (below the lock): Entry →
     * Middle → Exit with a purple fill that follows real bootstrap %. It
     * fills smoothly while building and fades out once connected; hidden idle.
     */
    private void updateTorLayers() {
        if (torLayersOverlay == null) return;
        boolean isTor = isTorSession();
        boolean connectingTor = connecting && isTor;
        boolean show = isTor && (connectingTor || (torSocksUp && !vpnActive));
        if (!show) {
            if (torLayersOverlay.getVisibility() == View.VISIBLE && !torLayersFaded) {
                torLayersFaded = true;
                if (vpnActive) {
                    // Connection fulfilled: brief full fill, then fade away once.
                    torLayersOverlay.setProgress(1f,
                        publicIp != null ? publicIp : "");
                    final View overlay = torLayersOverlay;
                    overlay.animate().alpha(0f).setStartDelay(650).setDuration(550)
                        .setInterpolator(new AccelerateDecelerateInterpolator())
                        .withEndAction(new Runnable() {
                            @Override public void run() {
                                overlay.setVisibility(View.GONE);
                                overlay.setAlpha(1f);
                            }
                        }).start();
                } else {
                    torLayersOverlay.animate().cancel();
                    torLayersOverlay.setVisibility(View.GONE);
                    torLayersFaded = false;
                }
            }
            return;
        }
        torLayersFaded = false;
        if (torLayersOverlay.getVisibility() != View.VISIBLE) {
            torLayersOverlay.animate().cancel();
            torLayersOverlay.setVisibility(View.VISIBLE);
            torLayersOverlay.setAlpha(0.85f);
            torLayersOverlay.animate().alpha(1f).setDuration(220).start();
        }
        float p;
        if (lastTorBootPct >= 0 && lastTorBootPct < 100) {
            // Bootstrap 0-99 fills the line smoothly from a small start;
            // Entry lights immediately, Middle near the halfway point,
            // Exit as bootstrap completes.
            p = 0.08f + (0.92f * (lastTorBootPct / 100f));
        } else if (lastTorBootPct >= 100) {
            p = 1f;
        } else {
            p = Math.max(targetProgress, torSocksUp ? 0.35f : 0f);
        }
        String ip = publicIp != null && publicIp.length() > 0 ? publicIp : "";
        torLayersOverlay.setProgress(p, ip);
    }

    private void addTorCountryDropdown() {
        final LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable rowBg = squircle(dp(10), 0xFF14181E);
        rowBg.setStroke(dp(1), 0x2AFFFFFF);
        row.setBackground(rowBg);
        String country = TorExitStore.country(this);
        torCountryIcon = countryIcon(country);
        row.addView(torCountryIcon, dp(26), dp(20));
        torCountryLabel = new TextView(this);
        torCountryLabel.setText(TorExitStore.label(country));
        torCountryLabel.setTextColor(Color.WHITE);
        torCountryLabel.setTextSize(14);
        torCountryLabel.setPadding(dp(12), 0, dp(8), 0);
        row.addView(torCountryLabel, new LinearLayout.LayoutParams(0, vw(), 1f));
        torCountryChevron = slimChevronView();
        row.addView(torCountryChevron, dp(18), dp(18));
        row.setContentDescription("Tor exit country: " + TorExitStore.label(country));
        row.setFocusable(true);
        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View view) {
                if (torCountryPopup != null && torCountryPopup.isShowing()) {
                    torCountryPopup.dismiss();
                    return;
                }
                LinearLayout choices = new LinearLayout(MainActivity.this);
                choices.setOrientation(LinearLayout.VERTICAL);
                // Clear the slim read-only scrollbar without crowding ticks.
                choices.setPadding(dp(6), dp(6), dp(12), dp(6));
                GradientDrawable listBg = squircle(dp(10), 0xF012151A);
                listBg.setStroke(dp(1), 0x33A855F7);
                SleekScrollView list = new SleekScrollView(MainActivity.this);
                list.setBackground(listBg);
                list.setClipToOutline(false);
                list.addView(choices, new ScrollView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                ));
                final PopupWindow popup = new PopupWindow(
                    list, Math.max(dp(200), row.getWidth()), vw(), true
                );
                popup.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
                popup.setOutsideTouchable(true);
                popup.setElevation(dp(12));
                popup.setOnDismissListener(new PopupWindow.OnDismissListener() {
                    @Override public void onDismiss() {
                        torCountryPopup = null;
                        if (torCountryChevron != null) {
                            torCountryChevron.animate().rotation(0f).setDuration(160).start();
                        }
                    }
                });
                String chosen = TorExitStore.country(MainActivity.this);
                for (final String code : TorExitStore.countries()) {
                    boolean selected = code.equals(chosen);
                    LinearLayout choice = new LinearLayout(MainActivity.this);
                    choice.setGravity(Gravity.CENTER_VERTICAL);
                    choice.setPadding(dp(8), dp(7), dp(8), dp(7));
                    choice.setBackground(squircle(dp(8), selected ? 0xFF1E1430 : Color.TRANSPARENT));
                    choice.addView(countryIcon(code), dp(26), dp(20));
                    TextView label = new TextView(MainActivity.this);
                    label.setText(TorExitStore.label(code));
                    label.setTextColor(selected ? 0xFFE9D5FF : Color.WHITE);
                    label.setTextSize(13);
                    label.setPadding(dp(12), 0, 0, 0);
                    choice.addView(label, new LinearLayout.LayoutParams(0, vw(), 1f));
                    if (selected) {
                        choice.addView(angledTickView(0xFFAE97C7), dp(18), dp(18));
                    }
                    choice.setFocusable(true);
                    choice.setOnClickListener(new View.OnClickListener() {
                        @Override public void onClick(View v) {
                            popup.dismiss();
                            if (code.equals(TorExitStore.country(MainActivity.this))) return;
                            if (!TorExitStore.setCountry(MainActivity.this, code)) {
                                setNotice("Could not save Tor exit country.");
                                return;
                            }
                            torCountryLabel.setText(TorExitStore.label(code));
                            row.removeView(torCountryIcon);
                            torCountryIcon = countryIcon(code);
                            row.addView(torCountryIcon, 0, new LinearLayout.LayoutParams(dp(26), dp(20)));
                            row.setContentDescription("Tor exit country: " + TorExitStore.label(code));
                            showCountryWarning(!code.isEmpty(), code);
                            boolean torActive = torSocksUp || (connecting && protocolIndex == PROTO_TOR)
                                || (pendingVpn != null && "tor".equals(pendingVpn.kind))
                                || (ZeroNodeVpnService.isRunning() && "tor".equals(ZeroNodeVpnService.lastKind()));
                            if (torActive || reconnectTorAfterStop) {
                                if (!disconnecting) disconnectAll();
                                reconnectTorAfterStop = true;
                            }
                        }
                    });
                    choices.addView(choice, mw(dp(40)));
                }
                // Scrollable list, five countries visible at a time. Include
                // the list's own 6dp top/bottom padding so exactly five rows
                // fit and the sixth is the only thing that scrolls.
                torCountryPopup = popup;
                if (torCountryChevron != null) {
                    torCountryChevron.animate().rotation(180f).setDuration(160).start();
                }
                showPopupSmart(popup, row,
                    dp(12) + Math.min(5, TorExitStore.countries().length) * dp(40));
            }
        });
        LinearLayout.LayoutParams lp = mw();
        lp.topMargin = dp(10);
        protocolBody.addView(row, lp);
    }

    private void showCountryWarning(boolean restricted, String country) {
        if (countryWarning != null) {
            rootFrame.removeView(countryWarning);
            countryWarning = null;
        }
        if (!restricted) return;
        final TextView warning = new TextView(this);
        warning.setText(TorExitStore.hasPublicRelays(country)
            ? "Restricting Tor to one exit country may take extra time to connect."
            : TorExitStore.label(country) + " has no public Tor exit relays — Tor may not connect. Pick Worldwide.");
        warning.setTextColor(Color.WHITE);
        warning.setTextSize(14);
        warning.setPadding(dp(16), dp(14), dp(16), dp(14));
        warning.setBackground(darkDialogBackground());
        warning.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM);
        android.view.WindowInsets insets = rootFrame.getRootWindowInsets();
        lp.setMargins(dp(16), 0, dp(16), dp(24) + (insets == null ? 0 : insets.getStableInsetBottom()));
        rootFrame.addView(warning, lp);
        countryWarning = warning;
        warning.setTranslationY(dp(24));
        warning.setAlpha(0f);
        warning.animate().translationY(0).alpha(1f).setDuration(180).start();
        handler.postDelayed(new Runnable() {
            @Override public void run() {
                if (countryWarning != warning) return;
                warning.animate().alpha(0f).setDuration(180).withEndAction(new Runnable() {
                    @Override public void run() {
                        rootFrame.removeView(warning);
                        if (countryWarning == warning) countryWarning = null;
                    }
                }).start();
            }
        }, 7000);
    }

    private View countryIcon(final String country) {
        View icon = new View(this) {
            private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
            @Override protected void onDraw(Canvas canvas) {
                float w = getWidth(), h = getHeight();
                paint.setStyle(Paint.Style.FILL);
                if (country.isEmpty()) {
                    paint.setColor(Color.WHITE);
                    paint.setStyle(Paint.Style.STROKE);
                    paint.setStrokeWidth(dp(1));
                    float r = Math.min(w, h) * 0.44f;
                    canvas.drawCircle(w / 2, h / 2, r, paint);
                    canvas.drawOval(w / 2 - r * 0.45f, h / 2 - r, w / 2 + r * 0.45f, h / 2 + r, paint);
                    canvas.drawLine(w / 2 - r, h / 2, w / 2 + r, h / 2, paint);
                } else if ("us".equals(country)) {
                    for (int stripe = 0; stripe < 13; stripe++) {
                        paint.setColor(stripe % 2 == 0 ? 0xFFB22234 : Color.WHITE);
                        canvas.drawRect(0, h * stripe / 13, w, h * (stripe + 1) / 13, paint);
                    }
                    paint.setColor(0xFF3C3B6E);
                    canvas.drawRect(0, 0, w * 0.45f, h * 7 / 13, paint);
                    paint.setColor(Color.WHITE);
                    for (int y = 0; y < 9; y++) {
                        int count = y % 2 == 0 ? 6 : 5;
                        for (int x = 0; x < count; x++) {
                            canvas.drawCircle(w * 0.45f * (x + (count == 6 ? 0.5f : 1f)) / 6,
                                h * 7 / 13 * (y + 0.5f) / 9, Math.max(0.6f, w * 0.012f), paint);
                        }
                    }
                } else {
                    drawFlag(canvas, country, w, h, paint);
                }
            }
        };
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return icon;
    }

    /**
     * Compact flag art for the exit list. Countries without hand-drawn art
     * fall back to their two-letter code on a dark chip, so adding a country
     * never shows a wrong flag.
     */
    private void drawFlag(Canvas canvas, String country, float w, float h, Paint paint) {
        switch (country) {
            case "de":
                bands(canvas, w, h, paint, true, new int[]{Color.BLACK, 0xFFDD0000, 0xFFFFCE00});
                return;
            case "nl":
                bands(canvas, w, h, paint, true, new int[]{0xFFAE1C28, Color.WHITE, 0xFF21468B});
                return;
            case "fr":
                bands(canvas, w, h, paint, false, new int[]{0xFF002395, Color.WHITE, 0xFFED2939});
                return;
            case "es":
                bands(canvas, w, h, paint, true, new int[]{0xFFAA151B, 0xFFF1BF00, 0xFFAA151B});
                return;
            case "ir":
                bands(canvas, w, h, paint, true, new int[]{0xFF239F40, Color.WHITE, 0xFFDA0000});
                return;
            case "se":
                paint.setColor(0xFF006AA7);
                canvas.drawRect(0, 0, w, h, paint);
                paint.setColor(0xFFFECC02);
                canvas.drawRect(w * 0.28f, 0, w * 0.44f, h, paint);
                canvas.drawRect(0, h * 0.40f, w, h * 0.60f, paint);
                return;
            case "ch":
                paint.setColor(0xFFD52B1E);
                canvas.drawRect(0, 0, w, h, paint);
                paint.setColor(Color.WHITE);
                canvas.drawRect(w * 0.42f, h * 0.20f, w * 0.58f, h * 0.80f, paint);
                canvas.drawRect(w * 0.20f, h * 0.42f, w * 0.80f, h * 0.58f, paint);
                return;
            case "gb":
                paint.setColor(0xFF012169);
                canvas.drawRect(0, 0, w, h, paint);
                paint.setStyle(Paint.Style.STROKE);
                paint.setColor(Color.WHITE);
                paint.setStrokeWidth(Math.max(1.1f, h * 0.15f));
                canvas.drawLine(0, 0, w, h, paint);
                canvas.drawLine(w, 0, 0, h, paint);
                paint.setColor(0xFFC8102E);
                paint.setStrokeWidth(Math.max(0.9f, h * 0.06f));
                canvas.drawLine(0, 0, w, h, paint);
                canvas.drawLine(w, 0, 0, h, paint);
                paint.setStyle(Paint.Style.FILL);
                paint.setColor(Color.WHITE);
                canvas.drawRect(w * 0.42f, 0, w * 0.58f, h, paint);
                canvas.drawRect(0, h * 0.40f, w, h * 0.60f, paint);
                paint.setColor(0xFFC8102E);
                canvas.drawRect(w * 0.45f, 0, w * 0.55f, h, paint);
                canvas.drawRect(0, h * 0.45f, w, h * 0.55f, paint);
                return;
            case "kr":
                paint.setColor(Color.WHITE);
                canvas.drawRect(0, 0, w, h, paint);
                paint.setColor(0xFFCD2E3A);
                canvas.drawArc(new RectF(w * 0.30f, h * 0.15f, w * 0.70f, h * 0.85f), 180, 180, true, paint);
                paint.setColor(0xFF0047A0);
                canvas.drawArc(new RectF(w * 0.30f, h * 0.15f, w * 0.70f, h * 0.85f), 0, 180, true, paint);
                paint.setColor(0xFF2B2B2B);
                canvas.drawRect(w * 0.08f, h * 0.22f, w * 0.22f, h * 0.30f, paint);
                canvas.drawRect(w * 0.78f, h * 0.22f, w * 0.92f, h * 0.30f, paint);
                canvas.drawRect(w * 0.08f, h * 0.70f, w * 0.22f, h * 0.78f, paint);
                canvas.drawRect(w * 0.78f, h * 0.70f, w * 0.92f, h * 0.78f, paint);
                return;
            case "cn":
                paint.setColor(0xFFDE2910);
                canvas.drawRect(0, 0, w, h, paint);
                paint.setColor(0xFFFFDE00);
                float unit = Math.min(w, h);
                drawStar(canvas, w * 0.24f, h * 0.34f, unit * 0.15f, paint);
                drawStar(canvas, w * 0.44f, h * 0.16f, unit * 0.055f, paint);
                drawStar(canvas, w * 0.50f, h * 0.30f, unit * 0.055f, paint);
                drawStar(canvas, w * 0.50f, h * 0.46f, unit * 0.055f, paint);
                drawStar(canvas, w * 0.44f, h * 0.60f, unit * 0.055f, paint);
                return;
            default:
                break;
        }
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(0xFF232A33);
        canvas.drawRect(0, 0, w, h, paint);
        paint.setColor(0xFF9AA3AD);
        paint.setTextAlign(Paint.Align.CENTER);
        paint.setTextSize(h * 0.58f);
        paint.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        canvas.drawText(country.toUpperCase(Locale.US),
            w * 0.5f, h * 0.5f - (paint.ascent() + paint.descent()) * 0.5f, paint);
        paint.setTypeface(null);
        paint.setTextAlign(Paint.Align.LEFT);
    }

    private static void bands(Canvas canvas, float w, float h, Paint paint,
                              boolean horizontal, int[] colors) {
        for (int i = 0; i < colors.length; i++) {
            paint.setColor(colors[i]);
            if (horizontal) {
                canvas.drawRect(0, h * i / colors.length, w, h * (i + 1) / colors.length, paint);
            } else {
                canvas.drawRect(w * i / colors.length, 0, w * (i + 1) / colors.length, h, paint);
            }
        }
    }

    private static void drawStar(Canvas canvas, float cx, float cy, float radius, Paint paint) {
        Path star = new Path();
        for (int i = 0; i < 10; i++) {
            double angle = -Math.PI / 2 + i * Math.PI / 5;
            float rr = (i % 2 == 0) ? radius : radius * 0.42f;
            float x = cx + (float) Math.cos(angle) * rr;
            float y = cy + (float) Math.sin(angle) * rr;
            if (i == 0) star.moveTo(x, y);
            else star.lineTo(x, y);
        }
        star.close();
        canvas.drawPath(star, paint);
    }

    private void addPrimaryConnect(String label) {
        // WireGuard/Outline bodies are shorter than Tor's. A weighted spacer
        // pushes Connect to the bottom so all three Connect buttons align and
        // the reserved Tor space is covered, not collapsed.
        if (torBodyHeightPx > 0 && protocolBody != null) {
            View spacer = new View(this);
            protocolBody.addView(spacer, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        }
        primaryConnectBtn = actionBtn(label, new View.OnClickListener() {
            @Override public void onClick(View v) { onPrimaryConnectClick(); }
        });
        stylePrimaryConnect(primaryConnectBtn);
        LinearLayout.LayoutParams clp = mw(dp(54));
        clp.topMargin = dp(12);
        protocolBody.addView(primaryConnectBtn, clp);
    }

    private void stylePrimaryConnect(Button btn) {
        if (btn == null) return;
        btn.setTextSize(17);
        // Same size as before, just a lighter weight so the black label on the
        // accent button reads as a normal label instead of a heavy one.
        btn.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        btn.setLetterSpacing(0.03f);
        btn.setPadding(dp(14), dp(12), dp(14), dp(12));
        Drawable bg = btn.getBackground();
        if (bg instanceof GradientDrawable) {
            ((GradientDrawable) bg).setCornerRadius(dp(12));
        }
    }

    private View addConnectionButton(View.OnClickListener l) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER);
        row.setPadding(dp(12), dp(8), dp(12), dp(8));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(10));
        bg.setColor(0xFFE8EDF2);
        row.setBackground(bg);
        ImageView plus = Icons.of(this, Icons.PLUS, 0xFF111418);
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(dp(18), dp(18));
        plp.rightMargin = dp(8);
        row.addView(plus, plp);
        TextView t = new TextView(this);
        t.setText("Add connection");
        t.setTextColor(0xFF111418);
        t.setTextSize(14);
        t.setGravity(Gravity.CENTER_VERTICAL);
        t.setIncludeFontPadding(false);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        row.addView(t, vw(), vw());
        row.setClickable(true);
        row.setOnClickListener(l);
        return row;
    }

    private View buildNodesCard() {
        LinearLayout card = softSection();
        card.addView(sectionTitle(getString(R.string.label_nodes), Color.WHITE), mw());

        LinearLayout toolbar = new LinearLayout(this);
        toolbar.setOrientation(LinearLayout.HORIZONTAL);
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setPadding(0, dp(6), 0, dp(6));
        hostInput = singleLine(getString(R.string.add_host_hint));
        toolbar.addView(hostInput, new LinearLayout.LayoutParams(0, dp(44), 1f));
        Button add = accentButton(getString(R.string.btn_add_host));
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String host = hostInput.getText().toString().trim();
                if (!host.isEmpty()) {
                    hostInput.setText("");
                    runDiscoveryFor(host);
                }
            }
        });
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(dp(72), dp(44));
        alp.leftMargin = dp(6);
        toolbar.addView(add, alp);
        Button refresh = secondaryButton(getString(R.string.btn_discover));
        refresh.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { runDiscovery(); }
        });
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(dp(88), dp(44));
        rlp.leftMargin = dp(6);
        toolbar.addView(refresh, rlp);
        card.addView(toolbar, mw());

        noticeText = muted(getString(R.string.label_no_servers));
        card.addView(noticeText, mw());
        serverListContainer = new LinearLayout(this);
        serverListContainer.setOrientation(LinearLayout.VERTICAL);
        card.addView(serverListContainer, mw());
        return card;
    }

    private View buildAppSplitCard() {
        LinearLayout card = softSection();
        card.addView(sectionTitle("App protection", 0xFFE8EAED), mw());

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(12), dp(12), dp(12));
        row.setBackground(pressable(0xFF14181E, 0xFF232A34, dp(10), 0x2AFFFFFF, dp(1)));
        row.setClickable(true);
        row.setFocusable(true);
        LinearLayout.LayoutParams rowLp = mw();
        rowLp.topMargin = dp(10);
        row.setMinimumHeight(dp(58));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Apps");
        title.setTextColor(Color.WHITE);
        title.setTextSize(14);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        texts.addView(title, mw());
        appSplitSummary = new TextView(this);
        appSplitSummary.setTextColor(0xFF8A9098);
        appSplitSummary.setTextSize(12);
        appSplitSummary.setSingleLine(true);
        appSplitSummary.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(appSplitSummary, mw());
        row.addView(texts, new LinearLayout.LayoutParams(0, vw(), 1f));

        allAppsSwitch = new GreenSwitch(this);
        allAppsSwitch.setOn(AppSplitStore.allApps(this), false);
        allAppsSwitch.setOnToggle(new GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                AppSplitStore.setProtectAll(MainActivity.this, on);
                updateAppSplitSummary();
                refreshAppProtectPage();
                noticeReconnectApps();
            }
        });
        row.addView(allAppsSwitch, dp(42), dp(26));
        View chev = slimChevronView();
        LinearLayout.LayoutParams chevLp = new LinearLayout.LayoutParams(dp(16), dp(16));
        chevLp.leftMargin = dp(8);
        row.addView(chev, chevLp);
        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openAppProtectPage(); }
        });
        card.addView(row, rowLp);
        updateAppSplitSummary();
        return card;
    }

    private void updateAppSplitSummary() {
        if (appSplitSummary != null) {
            appSplitSummary.setText(AppSplitStore.summaryLabel(this));
        }
        boolean all = AppSplitStore.allApps(this);
        if (allAppsSwitch != null) allAppsSwitch.setOn(all, false);
        if (protectAllSwitch != null) protectAllSwitch.setOn(all, false);
        if (protectAllSub != null) {
            protectAllSub.setText(AppSplitStore.summaryLabel(this));
        }
    }

    private void noticeReconnectApps() {
        if (vpnActive || connecting) {
            setNotice("Reconnect to apply which apps use the VPN.");
        }
    }

    private View buildAppProtectPage() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setVisibility(View.GONE);
        page.setClickable(true);
        page.setBackgroundColor(0xFF121212);
        int topPad = statusBarInsetPx() + dp(10);
        page.setPadding(dp(16), topPad, dp(6), dp(16));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        View back = Icons.of(this, Icons.BACK, 0xFFE8EAED);
        back.setPadding(dp(8), dp(8), dp(8), dp(8));
        back.setClickable(true);
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { closeAppProtectPage(); }
        });
        header.addView(back, dp(36), dp(36));
        TextView title = new TextView(this);
        title.setText("App protection");
        title.setTextColor(Color.WHITE);
        title.setTextSize(18);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, vw(), 1f);
        tlp.leftMargin = dp(8);
        header.addView(title, tlp);
        LinearLayout.LayoutParams hdrLp = mw();
        hdrLp.rightMargin = dp(10);
        page.addView(header, hdrLp);

        LinearLayout allRow = new LinearLayout(this);
        allRow.setOrientation(LinearLayout.HORIZONTAL);
        allRow.setGravity(Gravity.CENTER_VERTICAL);
        allRow.setPadding(dp(14), dp(14), dp(14), dp(14));
        GradientDrawable allBg = new GradientDrawable();
        allBg.setCornerRadius(dp(12));
        allBg.setColor(0xFF14181E);
        allBg.setStroke(dp(1), 0x2AFFFFFF);
        allRow.setBackground(allBg);
        LinearLayout.LayoutParams allLp = mw();
        allLp.topMargin = dp(16);
        allLp.rightMargin = dp(10);
        LinearLayout allTexts = new LinearLayout(this);
        allTexts.setOrientation(LinearLayout.VERTICAL);
        TextView allTitle = new TextView(this);
        allTitle.setText("Protect all apps");
        allTitle.setTextColor(Color.WHITE);
        allTitle.setTextSize(15);
        allTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        allTexts.addView(allTitle, mw());
        protectAllSub = new TextView(this);
        protectAllSub.setTextColor(0xFF8A9098);
        protectAllSub.setTextSize(12);
        allTexts.addView(protectAllSub, mw());
        allRow.addView(allTexts, new LinearLayout.LayoutParams(0, vw(), 1f));
        protectAllSwitch = new GreenSwitch(this);
        protectAllSwitch.setOn(AppSplitStore.allApps(this), false);
        protectAllSwitch.setOnToggle(new GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                AppSplitStore.setProtectAll(MainActivity.this, on);
                updateAppSplitSummary();
                refreshAppProtectPage();
                noticeReconnectApps();
            }
        });
        allRow.addView(protectAllSwitch, dp(42), dp(26));
        page.addView(allRow, allLp);

        appProtectList = new LinearLayout(this);
        appProtectList.setOrientation(LinearLayout.VERTICAL);
        appProtectList.setPadding(0, 0, dp(10), 0);
        SleekScrollView scroller = new SleekScrollView(this);
        scroller.setFillViewport(true);
        scroller.addView(appProtectList, mw());
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        );
        slp.topMargin = dp(12);
        page.addView(scroller, slp);
        appProtectPage = page;
        return page;
    }

    private void openAppProtectPage() {
        if (appProtectPage == null) return;
        appProtectPage.setVisibility(View.VISIBLE);
        if (appProtectList != null && appProtectList.getChildCount() == 0) {
            TextView loading = muted("Loading apps…");
            loading.setPadding(dp(8), dp(18), dp(8), dp(18));
            appProtectList.addView(loading, mw());
        }
        AppCatalog.load(this, new AppCatalog.Listener() {
            @Override public void onReady(List<AppCatalog.AppInfo> apps, boolean iconsReady) {
                if (isFinishing() || appProtectPage == null
                    || appProtectPage.getVisibility() != View.VISIBLE) {
                    return;
                }
                fillAppProtectList(apps);
            }
        });
    }

    private void closeAppProtectPage() {
        if (appProtectPage != null) appProtectPage.setVisibility(View.GONE);
        updateAppSplitSummary();
    }

    void openAppProtect() { openAppProtectPage(); }

    void openSettings(String section) {
        if (settingsPage == null) return;
        settingsPage.setVisibility(View.VISIBLE);
        if ("bridges".equals(section)) {
            final View target = settingsPage.findViewById(R.id.settings_bridges);
            if (target != null) {
                target.post(new Runnable() {
                    @Override public void run() {
                        target.requestRectangleOnScreen(new android.graphics.Rect(
                            0, 0, target.getWidth(), target.getHeight()), true);
                    }
                });
            }
        }
    }

    void closeSettings() {
        if (settingsPage != null) settingsPage.setVisibility(View.GONE);
        refreshChromeTitle();
    }

    void rebuildSettings() {
        if (rootFrame == null || settingsPage == null) return;
        boolean vis = settingsPage.getVisibility() == View.VISIBLE;
        int idx = rootFrame.indexOfChild(settingsPage);
        rootFrame.removeView(settingsPage);
        settingsPage = SettingsScreen.build(this);
        if (idx >= 0) {
            rootFrame.addView(settingsPage, idx, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        } else {
            rootFrame.addView(settingsPage, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        if (vis) settingsPage.setVisibility(View.VISIBLE);
    }

    void openGuide() {
        if (guidePage != null) guidePage.setVisibility(View.VISIBLE);
    }

    void closeGuide() {
        if (guidePage != null) guidePage.setVisibility(View.GONE);
    }

    void closeOnboarding() {
        if (onboardingPage != null) onboardingPage.setVisibility(View.GONE);
    }

    void refreshChromeTitle() {
        // Top branding chrome was removed; launcher name still lives in Settings.
    }

    void openExternalUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception e) {
            setNotice("No browser available.");
        }
    }

    private void refreshAppProtectPage() {
        if (appProtectPage == null || appProtectPage.getVisibility() != View.VISIBLE) return;
        List<AppCatalog.AppInfo> apps = AppCatalog.snapshot();
        if (!apps.isEmpty()) fillAppProtectList(apps);
    }

    private void fillAppProtectList(List<AppCatalog.AppInfo> apps) {
        if (appProtectList == null) return;
        appProtectList.removeAllViews();
        if (apps == null || apps.isEmpty()) {
            TextView empty = muted("No launchable apps found");
            empty.setPadding(dp(8), dp(16), dp(8), dp(16));
            appProtectList.addView(empty, mw());
            return;
        }
        List<AppCatalog.AppInfo> browsers = new ArrayList<AppCatalog.AppInfo>();
        List<AppCatalog.AppInfo> others = new ArrayList<AppCatalog.AppInfo>();
        for (int i = 0; i < apps.size(); i++) {
            AppCatalog.AppInfo a = apps.get(i);
            if (a.browser) browsers.add(a);
            else others.add(a);
        }
        addAppSection("Browsers", Icons.BROWSER, browsers);
        addAppSection("Other apps", Icons.APPS, others);
    }

    private void addAppSection(String title, int iconKind, List<AppCatalog.AppInfo> apps) {
        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.setPadding(dp(4), dp(16), dp(4), dp(6));
        View ic = Icons.of(this, iconKind, 0xFFE8EAED);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(dp(14), dp(14));
        ilp.rightMargin = dp(8);
        head.addView(ic, ilp);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(0xFF8A9098);
        t.setTextSize(12);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setAllCaps(true);
        t.setLetterSpacing(0.06f);
        head.addView(t, vw(), vw());
        appProtectList.addView(head, mw());
        if (apps.isEmpty()) {
            TextView empty = muted("None found");
            empty.setPadding(dp(8), dp(6), dp(8), dp(10));
            appProtectList.addView(empty, mw());
            return;
        }
        for (int i = 0; i < apps.size(); i++) {
            appProtectList.addView(makeAppProtectRow(apps.get(i)), mw());
        }
    }

    private View makeAppProtectRow(final AppCatalog.AppInfo app) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(10), dp(8), dp(10), dp(8));
        row.setMinimumHeight(dp(52));
        // Simple pressed highlight so a tap is clearly acknowledged.
        row.setBackground(pressable(0x00000000, 0x22FFFFFF, dp(8), 0, 0));
        row.setClickable(true);
        row.setFocusable(true);
        final ImageView icon = new ImageView(this);
        icon.setTag(app.pkg);
        // Placeholder now; the real icon loads off the main thread so a long
        // app list never stalls the page open.
        icon.setBackgroundColor(0xFF2A2E36);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(dp(34), dp(34));
        ilp.rightMargin = dp(12);
        row.addView(icon, ilp);
        AppCatalog.loadIcon(this, app, new AppCatalog.IconListener() {
            @Override public void onIcon(AppCatalog.AppInfo info, android.graphics.drawable.Drawable d) {
                if (d == null) return;
                if (info.pkg.equals(icon.getTag())) {
                    icon.setBackground(null);
                    icon.setImageDrawable(d);
                }
            }
        });
        TextView label = new TextView(this);
        label.setText(app.label);
        label.setTextColor(Color.WHITE);
        label.setTextSize(14);
        label.setSingleLine(true);
        label.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(label, new LinearLayout.LayoutParams(0, vw(), 1f));
        final GreenSwitch sw = new GreenSwitch(this);
        sw.setOn(AppSplitStore.isProtected(this, app.pkg), false);
        sw.setOnToggle(new GreenSwitch.OnToggle() {
            @Override public void onToggle(boolean on) {
                AppSplitStore.setAppProtected(
                    MainActivity.this, app.pkg, on, AppCatalog.allPackages()
                );
                updateAppSplitSummary();
                refreshAppProtectPage();
                noticeReconnectApps();
            }
        });
        row.addView(sw, dp(42), dp(26));
        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sw.performClick(); }
        });
        return row;
    }

    private View buildBottomActions() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER);
        bar.setPadding(dp(16), dp(18), dp(16), dp(10));

        LinearLayout pair = new LinearLayout(this);
        pair.setOrientation(LinearLayout.HORIZONTAL);
        pair.setGravity(Gravity.CENTER);
        pair.addView(footerIconButton(R.drawable.ic_settings, "Settings", new View.OnClickListener() {
            @Override public void onClick(View v) {
                openSettings(null);
            }
        }));
        View spacer = new View(this);
        pair.addView(spacer, new LinearLayout.LayoutParams(dp(36), 1));
        pair.addView(footerIconButton(R.drawable.ic_guide, "Guide", new View.OnClickListener() {
            @Override public void onClick(View v) { openGuide(); }
        }));
        bar.addView(pair, vw(), vw());
        return bar;
    }

    private View footerIconButton(int drawable, String label, View.OnClickListener l) {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setGravity(Gravity.CENTER_HORIZONTAL);
        col.setPadding(dp(16), dp(8), dp(16), dp(8));
        col.setClickable(true);
        col.setFocusable(true);
        ImageView icon = Icons.vector(this, drawable, 0xFFE3E3E3);
        col.addView(icon, dp(26), dp(26));
        TextView t = new TextView(this);
        t.setText(label);
        t.setTextColor(0xFFB8BDC4);
        t.setTextSize(10);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(4), 0, 0);
        t.setIncludeFontPadding(false);
        col.addView(t, vw(), vw());
        col.setOnClickListener(l);
        return col;
    }

    /**
     * Tiny build stamp at the very bottom of the home screen, so it is always
     * obvious which APK is actually running on the device.
     */
    private View buildVersionFooter() {
        TextView v = new TextView(this);
        v.setText(getString(R.string.app_version) + " · arm64");
        v.setTextColor(0xFF565C64);
        v.setTextSize(10);
        v.setTypeface(Typeface.MONOSPACE);
        v.setGravity(Gravity.CENTER);
        v.setIncludeFontPadding(false);
        v.setPadding(0, dp(2), 0, dp(2));
        LinearLayout.LayoutParams lp = mw();
        lp.topMargin = dp(2);
        v.setLayoutParams(lp);
        return v;
    }

    // ─── Connect / disconnect ─────────────────────────────────────────────

    private void onPrimaryConnectClick() {
        if (isSessionActive()) {
            disconnectAll();
            return;
        }
        showProgressCard();
        switch (protocolIndex) {
            case PROTO_TOR: connectTorFull(); break;
            case PROTO_WIREGUARD: connectWireGuard(); break;
            case PROTO_OUTLINE: connectOutline(); break;
            default: connectTorFull(); break;
        }
    }

    private boolean isSessionActive() {
        return connecting || vpnActive || torSocksUp
            || "connected".equals(activePhase)
            || "connecting".equals(activePhase);
    }

    private void updatePrimaryButton() {
        if (primaryConnectBtn == null) return;
        boolean active = isSessionActive();
        String label;
        int bg;
        int fg;
        if (protocolIndex == PROTO_TOR) {
            label = active ? "Disconnect Tor" : "Connect Tor";
            bg = active ? 0xFF2A2D35 : 0xFFA855F7;
            fg = Color.WHITE;
        } else {
            label = active ? "Disconnect" : "Connect";
            bg = active ? 0xFF2A2D35 : 0xFFE8EAED;
            fg = active ? Color.WHITE : Color.BLACK;
        }
        styleButton(primaryConnectBtn, label, bg, fg);
        stylePrimaryConnect(primaryConnectBtn);
    }

    private void connectWireGuard() {
        String conf = activeConfigText();
        if (conf.isEmpty()) {
            setNotice("Add a WireGuard connection first.");
            showAddConnectionDialog(ProfileStore.KIND_WG);
            return;
        }
        prefs().edit().putString("wg_profile", conf).commit();
        // Auto-save as named profile (Windows-like)
        ProfileStore.Profile auto = ProfileStore.save(
            this, selectedProfileId.length() > 0 ? selectedProfileId : null,
            ProfileStore.KIND_WG, null, conf, "", "", ""
        );
        if (auto == null) {
            setNotice("This connection was deleted.");
            return;
        }
        selectedProfileId = auto.id;
        String parsed = NativeBridge.parseWireGuard(conf);
        Map<String, String> kv = parseKV(parsed);
        if (!"OK".equals(kv.get("status"))) {
            setNotice(kv.get("message") != null ? kv.get("message") : "Invalid WireGuard config");
            return;
        }
        String clientIp = "10.8.0.2";
        String addr = kv.get("address");
        if (addr != null && addr.length() > 0) {
            // Prefer first IPv4 address from Address= line
            for (String part : addr.split(",")) {
                String first = part.trim();
                int slash = first.indexOf('/');
                if (slash > 0) first = first.substring(0, slash);
                if (first.indexOf(':') < 0 && first.indexOf('.') > 0) {
                    clientIp = first;
                    break;
                }
            }
        }
        File f = writeTempProfile("wg.conf", conf);
        pendingVpn = PendingVpn.wireguard(f.getAbsolutePath(), kv.get("endpoint"), clientIp);
        pendingVpn.profileId = auto.id;
        persistPendingVpn(pendingVpn);
        // DNS from conf when present
        String dns = dnsFromConfText(conf);
        if (dns != null && dns.length() > 0) pendingVpn.dns = dns;
        connecting = true;
        setProgressUi("wireguard", 0.15f, "requesting VPN permission");
        requestVpnPermission();
    }

    private static String dnsFromConfText(String conf) {
        if (conf == null) return null;
        for (String line : conf.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;
            int eq = t.indexOf('=');
            if (eq <= 0) continue;
            if (!"DNS".equalsIgnoreCase(t.substring(0, eq).trim())) continue;
            String val = t.substring(eq + 1).trim();
            if (val.isEmpty()) continue;
            int comma = val.indexOf(',');
            return comma > 0 ? val.substring(0, comma).trim() : val;
        }
        return null;
    }


    private void connectOutline() {
        String key = activeConfigText();
        if (key.isEmpty()) {
            setNotice("Add a Shadowsocks / Outline connection first.");
            showAddConnectionDialog(ProfileStore.KIND_OUTLINE);
            return;
        }
        prefs().edit().putString("outline_key", key).commit();
        ProfileStore.Profile auto = ProfileStore.save(
            this, selectedProfileId.length() > 0 ? selectedProfileId : null,
            ProfileStore.KIND_OUTLINE, null, key, "", "", ""
        );
        if (auto == null) {
            setNotice("This connection was deleted.");
            return;
        }
        selectedProfileId = auto.id;
        String parsed = NativeBridge.parseOutline(key);
        Map<String, String> kv = parseKV(parsed);
        if (!"OK".equals(kv.get("status"))) {
            setNotice(kv.get("message") != null ? kv.get("message") : "Invalid Outline key");
            return;
        }
        pendingVpn = PendingVpn.outline(
            kv.get("host"), kv.get("port"), kv.get("password"), kv.get("method"), key
        );
        pendingVpn.profileId = auto.id;
        persistPendingVpn(pendingVpn);
        connecting = true;
        setProgressUi("outline", 0.15f, "requesting VPN permission");
        requestVpnPermission();
    }

    private void connectTorFull() {
        if (!TorBundle.isTorSupported() || !TorBundle.libTorPresent(this)) {
            setNotice(getString(R.string.tor_arm64_only));
            return;
        }
        connecting = true;
        setNotice("Starting Tor…");
        activePhase = "connecting";
        updateConnectionPill("connecting", "Tor");
        setProgressUi("tor", 0.08f, "preparing expert bundle");
        updatePrimaryButton();

        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File home = TorBundle.ensureExtracted(MainActivity.this);
                    BridgeStore.writeTorrcExtra(MainActivity.this, home);
                    TorExitStore.writeTorrcExtra(MainActivity.this, home);
                    postProgress("tor", 0.18f, BridgeStore.enabled(MainActivity.this)
                        ? ("launching libTor.so · " + BridgeStore.summary(MainActivity.this))
                        : "launching libTor.so");
                    final String result = NativeBridge.startTorSocks(
                        home.getAbsolutePath(),
                        TorBundle.nativeLibDir(MainActivity.this)
                    );
                    final Map<String, String> kv = parseKV(result);
                    if (!"OK".equals(kv.get("status"))) {
                        handler.post(new Runnable() {
                            @Override public void run() {
                                connecting = false;
                                activePhase = "error";
                                updateConnectionPill("error", null);
                                setProgressUi("tor", 0f, nz(kv.get("message")));
                                setNotice(kv.get("message") != null ? kv.get("message") : result);
                                updatePrimaryButton();
                            }
                        });
                        return;
                    }
                    int port = 0;
                    try {
                        if (kv.get("socks_port") != null) {
                            port = Integer.parseInt(kv.get("socks_port"));
                        }
                    } catch (NumberFormatException ignored) {
                    }
                    torSocksUp = true;
                    torSocksPort = port;
                    postProgress("tor", 0.55f, "SOCKS ready :" + port + " \u00b7 building circuits");
                    // Wait for real bootstrap (Bootstrapped 100% in the Tor log).
                    // SOCKS alone is not ready \u2014 circuits still need consensus.
                    // Generous window (up to 4 minutes); the UI keeps updating.
                    boolean bootstrapped = false;
                    boolean triedBridgeFallback = false;
                    boolean bridgesOn = BridgeStore.enabled(MainActivity.this);
                    int waited = 0;
                    for (int i = 0; i < 480; i++) {
                        String boot = NativeBridge.torBootstrap();
                        int pct = parseBootPct(boot);
                        if (pct >= 0) lastTorBootPct = pct;
                        if (boot != null && boot.startsWith("OK")) {
                            postProgress("tor", 0.68f, "circuits ready");
                            bootstrapped = true;
                            break;
                        }
                        if (boot != null && boot.startsWith("STOPPED")) break;
                        float frac = 0.55f + (pct >= 0 ? (pct / 100f) * 0.13f : 0f);
                        postProgress("tor", frac,
                            pct >= 0 ? ("bootstrapping " + pct + "%") : "bootstrapping...");
                        // Direct Tor pinned low (typical of a network that
                        // blocks relays): retry once over the built-in
                        // Snowflake bridge, which lyrebird implements.
                        if (!triedBridgeFallback && !bridgesOn && waited >= 90
                            && (pct < 0 || pct < 50)) {
                            triedBridgeFallback = true;
                            bridgesOn = true;
                            try {
                                BridgeStore.setMode(MainActivity.this, BridgeStore.MODE_SNOWFLAKE);
                                BridgeStore.writeTorrcExtra(MainActivity.this, home);
                            } catch (Exception ignored) {
                            }
                            handler.post(new Runnable() {
                                @Override public void run() {
                                    setNotice("Direct Tor looks blocked here \u2014 retrying via Snowflake bridges\u2026");
                                }
                            });
                            postProgress("tor", 0.30f, "retrying via Snowflake bridges\u2026");
                            String retry = NativeBridge.startTorSocks(
                                home.getAbsolutePath(),
                                TorBundle.nativeLibDir(MainActivity.this)
                            );
                            Map<String, String> rkv = parseKV(retry);
                            if (!"OK".equals(rkv.get("status"))) {
                                break;
                            }
                            try {
                                if (rkv.get("socks_port") != null) {
                                    torSocksPort = Integer.parseInt(rkv.get("socks_port"));
                                }
                            } catch (NumberFormatException ignored) {
                            }
                            lastTorBootPct = -1;
                            waited = 0;
                            continue;
                        }
                        waited++;
                        try { Thread.sleep(500); } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                    if (!bootstrapped) {
                        final String stale = NativeBridge.torBootstrap();
                        final boolean bridgeNow = BridgeStore.enabled(MainActivity.this);
                        handler.post(new Runnable() {
                            @Override public void run() {
                                connecting = false;
                                activePhase = "error";
                                updateConnectionPill("error", null);
                                setProgressUi("tor", 0f, "Tor bootstrap timed out");
                                setNotice("Tor did not finish bootstrapping ("
                                    + (stale != null ? stale : "")
                                    + "). " + (bridgeNow
                                        ? "Try another network, or paste fresh obfs4 bridges in Settings."
                                        : "Your network may block Tor \u2014 turn on bridges in Settings."));
                                updatePrimaryButton();
                            }
                        });
                        return;
                    }
                    postProgress("tor", 0.72f, "attaching system tunnel");
                    handler.post(new Runnable() {
                        @Override
                        public void run() {
                            pendingVpn = PendingVpn.tor();
                            setNotice("Tor SOCKS ready — starting device tunnel…");
                            requestVpnPermission();
                        }
                    });
                } catch (Exception e) {
                    final String msg = e.getMessage();
                    handler.post(new Runnable() {
                        @Override public void run() {
                            connecting = false;
                            activePhase = "error";
                            updateConnectionPill("error", null);
                            setProgressUi("tor", 0f, msg != null ? msg : "Tor failed");
                            setNotice("Tor failed: " + msg);
                            updatePrimaryButton();
                        }
                    });
                }
            }
        }, "zn-tor-full").start();
    }

    private void postProgress(final String stage, final float frac, final String detail) {
        handler.post(new Runnable() {
            @Override public void run() {
                setProgressUi(stage, frac, detail);
            }
        });
    }

    static int parseBootPct(String boot) {
        if (boot == null) return -1;
        if (boot.startsWith("OK")) return 100;
        int idx = boot.indexOf("pct=");
        if (idx < 0) return -1;
        int start = idx + 4;
        int end = start;
        while (end < boot.length() && Character.isDigit(boot.charAt(end))) end++;
        if (end == start) return -1;
        try { return Integer.parseInt(boot.substring(start, end)); }
        catch (NumberFormatException e) { return -1; }
    }

    private void disconnectAll() {
        if (disconnecting) return;
        disconnecting = true;
        connectionGeneration.incrementAndGet();
        boolean torWasActive = torSocksUp
            || (pendingVpn != null && "tor".equals(pendingVpn.kind));
        if (torWasActive) {
            try {
                NativeBridge.stopEverything();
            } catch (Exception ignored) {
            }
        }
        setNotice(reconnectTorAfterStop ? "Switching Tor exit…" : "Disconnecting…");
        setProgressUi("idle", 0f, "disconnecting");
        updateConnectionPill("disconnected", null);
        updatePrimaryButton();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    NativeBridge.disconnect();
                } catch (Exception ignored) {
                }
                try {
                    NativeBridge.stopEverything();
                } catch (Exception ignored) {
                }
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        connecting = false;
                        vpnActive = false;
                        torSocksUp = false;
                        torSocksPort = 0;
                        lastTorBootPct = -1;
                        handler.removeCallbacks(torExitNoteHide);
                        torExitNoteArmed = false;
                        pendingVpn = null;
                        clearPendingVpnPersist();
                        activeServerId = null;
                        activePhase = "disconnected";
                        targetProgress = 0f;
                        displayProgress = 0f;
                        cancelProgressHide();
                        setNotice(reconnectTorAfterStop ? "Switching Tor exit…" : "Disconnected.");
                        setProgressUi("idle", 0f, "Idle");
                        updateConnectionPill("disconnected", null);
                        updatePrimaryButton();
                        applyProgressDisplay();
                        try {
                            Intent stop = ZeroNodeVpnService.stopIntent(MainActivity.this);
                            if (Build.VERSION.SDK_INT >= 26) {
                                try {
                                    startForegroundService(stop);
                                } catch (Exception e) {
                                    startService(stop);
                                }
                            } else {
                                startService(stop);
                            }
                        } catch (Exception e) {
                            try {
                                stopService(ZeroNodeVpnService.stopIntent(MainActivity.this));
                            } catch (Exception ignored) {
                            }
                        }
                        refreshPublicIp(true);
                        renderServerList();
                        boolean reconnect = reconnectTorAfterStop;
                        reconnectTorAfterStop = false;
                        disconnecting = false;
                        if (reconnect) connectTorFull();
                    }
                });
            }
        }, "zn-disconnect").start();
    }

    // ─── Generic auth callback (server password etc.) ─────────────────────

    private interface AuthCallback {
        void onAuth(String user, String pass);
    }

    private void showAuthPopup(final AuthCallback cb) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(22), dp(12), dp(22), dp(4));
        final EditText user = singleLine("Username");
        final EditText pass = singleLine("Password");
        layout.addView(user, mw());
        layout.addView(passwordRow(pass), mw());
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
            .setTitle("Authenticate")
            .setMessage("This connection needs a username and password.")
            .setView(layout)
            .setPositiveButton(R.string.btn_connect, new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    cb.onAuth(user.getText().toString(), pass.getText().toString());
                }
            })
            .setNegativeButton(R.string.dialog_cancel, null)
            .show();
    }

    // ─── Import / drag-drop ───────────────────────────────────────────────

    private void pickImport(String target) {
        importTarget = target;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
            "text/plain", "application/octet-stream", "*/*"
        });
        try {
            startActivityForResult(intent, IMPORT_REQUEST_CODE);
        } catch (Exception e) {
            setNotice("File picker unavailable: " + e.getMessage());
        }
    }

    private void handleIncomingShare(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (Intent.ACTION_SEND.equals(action) && intent.getParcelableExtra(Intent.EXTRA_STREAM) != null) {
            Uri uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (uri != null) {
                guessImportTarget(uri);
                readImportedFile(uri);
            }
        } else if (Intent.ACTION_VIEW.equals(action) && intent.getData() != null) {
            Uri uri = intent.getData();
            guessImportTarget(uri);
            readImportedFile(uri);
        }
    }

    private void guessImportTarget(Uri uri) {
        String path = uri != null ? uri.getLastPathSegment() : null;
        if (path == null && uri != null) path = uri.toString();
        if (path == null) path = "";
        String lower = path.toLowerCase(Locale.US);
        if (lower.endsWith(".conf") || lower.contains("wireguard") || lower.contains("wg-")) {
            importTarget = "wg";
        } else if (lower.contains("outline") || lower.contains("ss://") || lower.endsWith(".json")) {
            importTarget = "outline";
        } else {
            importTarget = protocolIndex == PROTO_OUTLINE ? "outline" : "wg";
        }
    }

    /** Content-aware protocol switch + target after reading file body. */
    private void applySmartImport(String text, String fileName) {
        String detected = ProfileStore.detectKind(text, fileName);
        if (detected == null) {
            // fall back to current importTarget
            if ("outline".equals(importTarget)) detected = ProfileStore.KIND_OUTLINE;
            else detected = ProfileStore.KIND_WG;
        }
        int targetIdx = PROTO_WIREGUARD;
        String target = "wg";
        if (ProfileStore.KIND_OUTLINE.equals(detected)) {
            targetIdx = PROTO_OUTLINE;
            target = "outline";
        } else {
            targetIdx = PROTO_WIREGUARD;
            target = "wg";
        }
        importTarget = target;
        if (protocolIndex != targetIdx) {
            selectProtocol(targetIdx);
        }
        if (addDialogContent != null) {
            addDialogContent.setText(text);
            setNotice("Imported into the add-connection window.");
            return;
        }
        if (profileInput != null) {
            profileInput.setText(text);
        }
        ProfileStore.Profile saved = ProfileStore.save(
            this, null, detected, null, text, "", "", ""
        );
        applySavedProfile(saved, false);
        setNotice("Imported as " + kindLabel(detected) + " · saved: " + saved.name);
    }

    /**
     * File-dock / multi-window drag-and-drop (OEM sidebars + cross-app DnD).
     * Copies dropped WireGuard / Outline files into private storage then imports.
     * Shows a full-screen drop zone while the drag is over the app.
     */
    private void installDropTarget(View root) {
        root.setOnDragListener(new View.OnDragListener() {
            @Override
            public boolean onDrag(View v, DragEvent event) {
                switch (event.getAction()) {
                    case DragEvent.ACTION_DRAG_STARTED: {
                        android.content.ClipDescription desc = event.getClipDescription();
                        boolean accept = desc == null
                            || desc.hasMimeType(android.content.ClipDescription.MIMETYPE_TEXT_URILIST)
                            || desc.hasMimeType(android.content.ClipDescription.MIMETYPE_TEXT_PLAIN)
                            || desc.hasMimeType("*/*")
                            || desc.getMimeTypeCount() > 0;
                        if (accept) {
                            // Show overlay as soon as a drag begins over the app
                            showDropOverlay(true);
                        }
                        return accept;
                    }
                    case DragEvent.ACTION_DRAG_ENTERED:
                        showDropOverlay(true);
                        return true;
                    case DragEvent.ACTION_DRAG_LOCATION:
                        return true;
                    case DragEvent.ACTION_DRAG_EXITED:
                        // Keep overlay while drag session active; hide only on END
                        return true;
                    case DragEvent.ACTION_DROP: {
                        showDropOverlay(false);
                        return handleFileDockDrop(event);
                    }
                    case DragEvent.ACTION_DRAG_ENDED:
                        showDropOverlay(false);
                        return true;
                    default:
                        return false;
                }
            }
        });
    }

    private void showDropOverlay(boolean on) {
        if (dropOverlay == null) return;
        dropOverlay.setVisibility(on ? View.VISIBLE : View.GONE);
        if (on && dropOverlayTitle != null) {
            dropOverlayTitle.setText("Drop VPN profile here");
            dropOverlayHint.setText("Accepts WireGuard .conf and Outline keys");
        }
    }

    private boolean handleFileDockDrop(DragEvent event) {
        // 1) Temporary URI permission for system File Dock / SuperHub / multi-window
        DragAndDropPermissions dropPermissions = null;
        try {
            dropPermissions = requestDragAndDropPermissions(event);
        } catch (Exception ignored) {
        }

        final DragAndDropPermissions perms = dropPermissions;
        try {
            ClipData clip = event.getClipData();
            if (clip == null || clip.getItemCount() == 0) {
                setNotice("Drop ignored — no file data.");
                return false;
            }

            final List<Uri> uris = new ArrayList<>();
            for (int i = 0; i < clip.getItemCount(); i++) {
                ClipData.Item item = clip.getItemAt(i);
                if (item == null) continue;
                Uri uri = item.getUri();
                if (uri != null) {
                    uris.add(uri);
                    continue;
                }
                // Some docks put path/text only
                CharSequence text = item.coerceToText(this);
                if (text != null && text.length() > 20) {
                    String body = text.toString();
                    String detected = ProfileStore.detectKind(body, "dropped.txt");
                    if (ProfileStore.KIND_WG.equals(detected)
                        || ProfileStore.KIND_OUTLINE.equals(detected)) {
                        applySmartImport(body, ProfileStore.KIND_OUTLINE.equals(detected)
                            ? "dropped.json" : "dropped.conf");
                        return true;
                    }
                }
            }

            if (uris.isEmpty()) {
                setNotice("Drop ignored — only WireGuard .conf or Outline keys are accepted.");
                return false;
            }

            // Process on background thread; release permissions when done
            new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        int accepted = 0;
                        for (Uri uri : uris) {
                            String name = resolveDisplayName(uri);
                            if (!isAcceptedProfileFile(name, uri)) {
                                final String rejected = name != null ? name : uri.toString();
                                handler.post(new Runnable() {
                                    @Override public void run() {
                                        setNotice("Ignored (not a WireGuard/Outline profile): " + rejected);
                                    }
                                });
                                continue;
                            }
                            // Private sandbox copy — never store content:// long-term
                            File local = copyUriToPrivateDock(uri, name);
                            if (local == null) continue;
                            final String text = readFileUtf8(local);
                            final String fileName = local.getName();
                            if (text == null || text.trim().isEmpty()) continue;
                            accepted++;
                            handler.post(new Runnable() {
                                @Override public void run() {
                                    applySmartImport(text, fileName);
                                }
                            });
                        }
                        if (accepted == 0) {
                            handler.post(new Runnable() {
                                @Override public void run() {
                                    setNotice("No WireGuard or Outline profiles in drop.");
                                }
                            });
                        }
                    } finally {
                        if (perms != null) {
                            try {
                                perms.release();
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }
            }, "zn-dock-drop").start();
            return true;
        } catch (Exception e) {
            if (perms != null) {
                try {
                    perms.release();
                } catch (Exception ignored) {
                }
            }
            setNotice("Drop failed: " + e.getMessage());
            return false;
        }
    }

    /** WireGuard .conf and Outline/ss keys for file-dock drops. */
    private boolean isAcceptedProfileFile(String displayName, Uri uri) {
        String name = displayName != null ? displayName : "";
        String lower = name.toLowerCase(Locale.US);
        if (lower.endsWith(".conf") || lower.endsWith(".json") || lower.endsWith(".txt")) return true;
        if (uri != null) {
            String path = uri.getLastPathSegment();
            if (path != null) {
                String pl = path.toLowerCase(Locale.US);
                if (pl.endsWith(".conf") || pl.endsWith(".json") || pl.contains(".conf")) {
                    return true;
                }
            }
        }
        return false;
    }

    private String resolveDisplayName(Uri uri) {
        if (uri == null) return null;
        String name = null;
        try {
            android.database.Cursor c = getContentResolver().query(uri, null, null, null, null);
            if (c != null) {
                try {
                    int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (c.moveToFirst() && idx >= 0) {
                        name = c.getString(idx);
                    }
                } finally {
                    c.close();
                }
            }
        } catch (Exception ignored) {
        }
        if (name == null || name.length() == 0) {
            name = uri.getLastPathSegment();
        }
        return name;
    }

    /**
     * Stream content:// into app-private storage so access survives after
     * drag permissions are released.
     */
    private File copyUriToPrivateDock(Uri uri, String displayName) {
        try {
            File dir = new File(getFilesDir(), "private_dock_files");
            if (!dir.exists()) dir.mkdirs();
            String safe = displayName != null ? displayName : ("dropped_" + System.currentTimeMillis());
            // Strip path separators from display name
            safe = safe.replace('/', '_').replace('\\', '_');
            if (!safe.toLowerCase(Locale.US).endsWith(".conf")
                && !safe.toLowerCase(Locale.US).endsWith(".json")
                && !safe.toLowerCase(Locale.US).endsWith(".txt")) {
                String path = uri.getLastPathSegment();
                if (path != null && path.toLowerCase(Locale.US).contains(".json")) {
                    safe = safe + ".json";
                } else {
                    safe = safe + ".conf";
                }
            }
            File local = new File(dir, safe);
            InputStream in = getContentResolver().openInputStream(uri);
            if (in == null) return null;
            try {
                FileOutputStream out = new FileOutputStream(local);
                try {
                    byte[] buf = new byte[8192];
                    int n;
                    int total = 0;
                    while ((n = in.read(buf)) >= 0) {
                        out.write(buf, 0, n);
                        total += n;
                        if (total > 2 * 1024 * 1024) {
                            throw new IOException("file too large (>2MB)");
                        }
                    }
                } finally {
                    out.close();
                }
            } finally {
                in.close();
            }
            return local;
        } catch (Exception e) {
            Log.w("ZeroNode", "dock copy failed: " + e.getMessage());
            return null;
        }
    }

    private static String readFileUtf8(File f) {
        try {
            InputStream in = new java.io.FileInputStream(f);
            try {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) >= 0) bos.write(buf, 0, n);
                return new String(bos.toByteArray(), StandardCharsets.UTF_8);
            } finally {
                in.close();
            }
        } catch (Exception e) {
            return null;
        }
    }

    private void readImportedFile(final Uri uri) {
        setNotice("Reading file…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    String name = resolveDisplayName(uri);
                    // Picker / share: prefer .conf / Outline keys, still sniff content
                    File local = copyUriToPrivateDock(uri,
                        name != null ? name : "import_" + System.currentTimeMillis());
                    final String text;
                    final String nameHint;
                    if (local != null) {
                        text = readFileUtf8(local);
                        nameHint = local.getName();
                    } else {
                        InputStream in = getContentResolver().openInputStream(uri);
                        if (in == null) throw new Exception("could not open file");
                        ByteArrayOutputStream bos = new ByteArrayOutputStream();
                        byte[] buf = new byte[8192];
                        int n;
                        int total = 0;
                        while ((n = in.read(buf)) >= 0) {
                            bos.write(buf, 0, n);
                            total += n;
                            if (total > 2 * 1024 * 1024) {
                                throw new Exception("file too large (>2MB)");
                            }
                        }
                        in.close();
                        text = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                        nameHint = name != null ? name : uri.getLastPathSegment();
                    }
                    if (text == null || text.trim().isEmpty()) {
                        throw new Exception("empty file");
                    }
                    handler.post(new Runnable() {
                        @Override
                        public void run() {
                            applySmartImport(text, nameHint != null ? nameHint : "import");
                        }
                    });
                } catch (Exception e) {
                    final String msg = e.getMessage();
                    handler.post(new Runnable() {
                        @Override public void run() {
                            setNotice("Import failed: " + msg);
                        }
                    });
                }
            }
        }, "zn-import").start();
    }

    // ─── Discovery ────────────────────────────────────────────────────────

    private void runDiscovery() {
        runDiscovery(true);
    }

    private void runDiscovery(final boolean announce) {
        if (announce) setNotice("Discovering servers…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result = NativeBridge.discover("");
                final List<ServerInfo> parsed = parseServers(result);
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        servers = parsed;
                        renderServerList();
                        if (announce) {
                            setNotice(servers.isEmpty() ? "No servers found. Add a host." : null);
                        }
                    }
                });
            }
        }, "zn-discover").start();
    }

    private void runDiscoveryFor(final String host) {
        setNotice("Discovering " + host + "…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result = NativeBridge.discover(host);
                final List<ServerInfo> parsed = parseServers(result);
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        for (ServerInfo s : parsed) {
                            boolean exists = false;
                            for (int i = 0; i < servers.size(); i++) {
                                if (servers.get(i).id.equals(s.id)) {
                                    servers.set(i, s);
                                    exists = true;
                                    break;
                                }
                            }
                            if (!exists) servers.add(s);
                        }
                        renderServerList();
                        setNotice(null);
                    }
                });
            }
        }, "zn-discover-host").start();
    }

    private void runConnectServer(final ServerInfo server, final String password) {
        setNotice("Connecting to " + server.name + "…");
        connecting = true;
        updateConnectionPill("connecting", server.name);
        updatePrimaryButton();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result = NativeBridge.connect(server.endpoint, password);
                final Map<String, String> values = parseKV(result);
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        if ("OK".equals(values.get("status"))) {
                            activeServerId = values.get("server_id");
                            if (activeServerId == null) activeServerId = server.id;
                            activePhase = "connected";
                            updateConnectionPill("connected", values.get("server"));
                            if (globeView != null) {
                                globeView.panToCountry(server.countryCode, server.name);
                            }
                            pendingVpn = PendingVpn.zeronode(
                                values.get("profile"),
                                values.get("client_ip"),
                                values.get("server")
                            );
                            setNotice("Lease OK — starting VPN…");
                            renderServerList();
                            requestVpnPermission();
                        } else {
                            connecting = false;
                            activePhase = "error";
                            updateConnectionPill("error", null);
                            setNotice(values.get("message") != null
                                ? values.get("message") : "Connection failed");
                            updatePrimaryButton();
                        }
                    }
                });
            }
        }, "zn-connect").start();
    }

    private void renderServerList() {
        serverListContainer.removeAllViews();
        if (servers.isEmpty()) {
            noticeText.setText(R.string.label_no_servers);
            return;
        }
        int online = 0;
        for (ServerInfo s : servers) if (s.online) online++;
        noticeText.setText(String.format(Locale.US, "%d online / %d offline",
            online, servers.size() - online));
        for (ServerInfo server : servers) {
            serverListContainer.addView(buildServerCard(server));
        }
    }

    private View buildServerCard(final ServerInfo server) {
        boolean isActive = server.id.equals(activeServerId) && !"disconnected".equals(activePhase);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(10));
        bg.setColor(isActive ? 0xFF242424 : 0xFF1A1A1A);
        bg.setStroke(dp(1), isActive ? 0xFFE8EAED : 0xFF1A1A1A);
        card.setBackground(bg);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView flag = new TextView(this);
        flag.setText(countryFlag(server.countryCode));
        flag.setTextSize(20);
        flag.setPadding(0, 0, dp(8), 0);
        top.addView(flag, vw(), vw());
        LinearLayout names = new LinearLayout(this);
        names.setOrientation(LinearLayout.VERTICAL);
        TextView name = new TextView(this);
        name.setText(server.name);
        name.setTextColor(server.online ? Color.WHITE : 0xFF444444);
        name.setTypeface(null, Typeface.BOLD);
        name.setTextSize(14);
        names.addView(name, mw());
        names.addView(muted(server.countryName), mw());
        top.addView(names, new LinearLayout.LayoutParams(0, vw(), 1f));
        card.addView(top, mw());

        LinearLayout bottom = new LinearLayout(this);
        bottom.setOrientation(LinearLayout.HORIZONTAL);
        bottom.setGravity(Gravity.CENTER_VERTICAL);
        bottom.setPadding(0, dp(6), 0, 0);
        TextView ep = muted(server.hasPassword ? maskEndpoint(server.endpoint) : server.endpoint);
        ep.setTypeface(Typeface.MONOSPACE);
        bottom.addView(ep, new LinearLayout.LayoutParams(0, vw(), 1f));
        if (isActive) {
            Button b = accentButton("Connected");
            b.setEnabled(false);
            b.setAlpha(0.7f);
            bottom.addView(b, dp(110), dp(40));
        } else if (server.online) {
            Button b = accentButton(getString(R.string.btn_connect));
            b.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (server.hasPassword) showPasswordDialog(server);
                    else runConnectServer(server, null);
                }
            });
            bottom.addView(b, dp(110), dp(40));
        } else {
            Button b = secondaryButton("Offline");
            b.setEnabled(false);
            b.setAlpha(0.4f);
            bottom.addView(b, dp(110), dp(40));
        }
        card.addView(bottom, mw());
        LinearLayout.LayoutParams lp = mw();
        lp.topMargin = dp(6);
        card.setLayoutParams(lp);
        return card;
    }

    private void showPasswordDialog(final ServerInfo server) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(22), dp(12), dp(22), dp(4));
        final EditText passwordField = singleLine(getString(R.string.dialog_password_hint));
        layout.addView(passwordRow(passwordField), mw());
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
            .setTitle("Authenticate to " + server.name)
            .setView(layout)
            .setPositiveButton(R.string.btn_connect, new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    String password = passwordField.getText().toString();
                    runConnectServer(server, password.isEmpty() ? null : password);
                }
            })
            .setNegativeButton(R.string.dialog_cancel, null)
            .show();
    }

    // ─── IP / progress / VPN permission ───────────────────────────────────

    /**
     * Real public-IP refresh (IPv4 and/or IPv6).
     * <ul>
     *   <li>Outline / Tor → SOCKS exit (package excluded from VPN)</li>
     *   <li>WireGuard → app rides the TUN (no disallow); plain HTTP = exit IP</li>
     *   <li>Generic VPN Network bind as fallback</li>
     *   <li>Offline → UI stays open, shows "No internet"</li>
     * </ul>
     */
    private void refreshPublicIp(final boolean forcePan) {
        final int gen = ipRefreshGen.incrementAndGet();
        final boolean tunnelUp = vpnActive || ZeroNodeVpnService.isRunning() || torSocksUp;
        setRefreshLoading(true);

        new Thread(new Runnable() {
            @Override
            public void run() {
                if (gen != ipRefreshGen.get()) return;

                String v4 = null;
                String v6 = "";
                String v6Geo = null;
                IpLookup.Details d4 = null;
                IpLookup.Details d6 = null;
                int attempts = tunnelUp ? 5 : 2;
                for (int i = 0; i < attempts; i++) {
                    if (gen != ipRefreshGen.get()) return;
                    IpLookupResult r = lookupPublicIps(tunnelUp);
                    if (r.v4Ok || r.v6Ok) {
                        v4 = r.v4;
                        v6 = r.v6 != null ? r.v6 : "";
                        v6Geo = r.v6Geo;
                        IpLookup.Route route = currentIpRoute(tunnelUp);
                        if (r.v4Ok) {
                            String bare = kvField(r.v4, "ip");
                            if (bare == null || bare.length() == 0) {
                                Map<String, String> kv0 = parseKV(r.v4);
                                bare = kv0.get("ip");
                            }
                            IpLookup.Details seam = null;
                            try {
                                seam = IpLookup.lookupIpDetails(MainActivity.this, bare, route);
                            } catch (Exception e) {
                                seam = null;
                            }
                            if (seam != null) {
                                d4 = seam;
                            } else {
                                d4 = detailsFromKv(r.v4, bare);
                            }
                        }
                        if (r.v6Ok) {
                            String bare6 = r.v6 != null ? r.v6.trim().split("\\s+")[0] : "";
                            IpLookup.Details seam6 = null;
                            try {
                                seam6 = IpLookup.lookupIpDetails(MainActivity.this, bare6, route);
                            } catch (Exception e) {
                                seam6 = null;
                            }
                            if (seam6 != null) {
                                d6 = seam6;
                            } else if (v6Geo != null) {
                                d6 = detailsFromKv(v6Geo, bare6);
                            }
                            if (d6 == null && bare6.contains(":")) {
                                d6 = new IpLookup.Details(bare6, "", "", "", "", "", "",
                                    Double.NaN, Double.NaN, IpLookup.Source.API);
                            }
                        }
                        break;
                    }
                    try {
                        Thread.sleep(tunnelUp ? 700 : 250);
                    } catch (InterruptedException ignored) {
                    }
                }

                if (gen != ipRefreshGen.get()) return;
                final String finalV4 = v4;
                final String finalV6 = v6;
                final String finalV6Geo = v6Geo;
                final IpLookup.Details finalD4 = d4;
                final IpLookup.Details finalD6 = d6;
                final boolean viaTunnel = tunnelUp;
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (gen != ipRefreshGen.get()) return;
                        applyIpLookupResult(finalV4, finalV6, finalV6Geo,
                            finalD4, finalD6, viaTunnel, forcePan);
                    }
                });
            }
        }, "zn-ip").start();
    }

    private void applyIpLookupResult(
        String v4kv, String ipv6, String ipv6Geo,
        IpLookup.Details seamV4, IpLookup.Details seamV6,
        boolean viaTunnel, boolean forcePan
    ) {
        setRefreshLoading(false);
        Map<String, String> kv = parseKV(v4kv);
        boolean kvV4ok = "OK".equals(kv.get("status")) && kv.get("ip") != null
            && kv.get("ip").length() > 0 && !kv.get("ip").contains(":");
        boolean kvV6ok = ipv6 != null && ipv6.length() > 0 && ipv6.contains(":");
        boolean v4ok = kvV4ok || (seamV4 != null && seamV4.ip.length() > 0);
        boolean v6ok = kvV6ok || (seamV6 != null && seamV6.ip.contains(":"));
        Map<String, String> v6kv = ipv6Geo != null && ipv6Geo.startsWith("OK")
            ? parseKV(ipv6Geo) : null;

        if (!v4ok && !v6ok) {
            publicIp = "No internet";
            publicIpV6 = "";
            publicCountry = "";
            publicCountryCode = "";
            publicIsp = "";
            publicCity = "";
            deviceV4Details = null;
            deviceV6Details = null;
            updateDeviceIpCard();
            updateGlobeOverlay();
            if (viaTunnel) {
                setNotice("Could not read exit IP yet — tap ↻ IP again.");
            } else {
                setNotice(null);
            }
            return;
        }

        if (v4ok) {
            IpLookup.Details useV4 = seamV4;
            if (useV4 == null) {
                useV4 = detailsFromKv(v4kv, kv.get("ip"));
            }
            deviceV4Details = useV4;
            if (useV4 != null && !isIpv4Literal(useV4.ip)) {
                // The IPv4 slot only ever holds a real IPv4.
                useV4 = null;
                deviceV4Details = null;
            }
            if (useV4 != null) {
                publicIp = useV4.ip;
                publicCountry = useV4.country.length() > 0 ? useV4.country : nz(kv.get("country"));
                publicCountryCode = useV4.countryCode.length() == 2
                    ? useV4.countryCode : nz(kv.get("country_code"));
                publicCity = useV4.city.length() > 0 ? useV4.city : nz(kv.get("city"));
                publicIsp = useV4.isp.length() > 0 ? useV4.isp : nz(kv.get("isp"));
            } else {
                publicIp = kv.get("ip");
                publicCountry = kv.get("country") != null ? kv.get("country") : "";
                publicCountryCode = kv.get("country_code") != null ? kv.get("country_code") : "";
                publicCity = kv.get("city") != null ? kv.get("city") : "";
                publicIsp = kv.get("isp") != null ? kv.get("isp") : "";
            }
            if (v6ok) {
                IpLookup.Details useV6 = seamV6;
                if (useV6 == null && v6kv != null) {
                    String bare6 = ipv6 != null ? ipv6.trim().split("\\s+")[0] : "";
                    useV6 = detailsFromKv(ipv6Geo, bare6);
                }
                if (useV6 == null && ipv6 != null && ipv6.contains(":")) {
                    String bare6b = ipv6.trim().split("\\s+")[0];
                    useV6 = new IpLookup.Details(bare6b, "", "", "", "", "", "",
                        Double.NaN, Double.NaN, IpLookup.Source.API);
                }
                deviceV6Details = useV6;
                if (useV6 != null && useV6.ip.length() > 0) {
                    publicIpV6 = useV6.ip;
                } else {
                    publicIpV6 = ipv6 != null ? ipv6.trim().split("\\s+")[0] : "";
                }
            } else {
                deviceV6Details = null;
                publicIpV6 = "";
            }
            IpLookup.Details primary = deviceV4Details != null ? deviceV4Details : deviceV6Details;
            String flag = countryFlag(publicCountryCode);
            String locLabel = publicCity.length() > 0
                ? (publicCity + (publicCountry.length() > 0 ? ", " + publicCountry : ""))
                : publicCountry;
            float lat = Float.NaN;
            float lon = Float.NaN;
            if (primary != null && !Double.isNaN(primary.lat) && !Double.isNaN(primary.lon)) {
                lat = (float) primary.lat;
                lon = (float) primary.lon;
            } else {
                try {
                    if (kv.get("lat") != null && kv.get("lat").length() > 0) {
                        lat = Float.parseFloat(kv.get("lat"));
                    }
                    if (kv.get("lon") != null && kv.get("lon").length() > 0) {
                        lon = Float.parseFloat(kv.get("lon"));
                    }
                } catch (NumberFormatException ignored) {
                }
            }
            boolean hasCoords = !Float.isNaN(lat) && !Float.isNaN(lon)
                && !(lat == 0f && lon == 0f)
                && lat >= -90f && lat <= 90f && lon >= -180f && lon <= 180f;
            if (globeView != null) {
                if (forcePan) {
                    if (hasCoords) {
                        globeView.panToExit(lat, lon, flag, publicIp, locLabel);
                    } else if (publicCountryCode.length() == 2) {
                        globeView.setExitBadge(flag, publicIp, locLabel);
                        globeView.panToCountry(publicCountryCode, locLabel.length() > 0
                            ? locLabel : publicIp);
                    } else {
                        globeView.setExitBadge(flag, publicIp, locLabel);
                    }
                } else {
                    globeView.setExitBadge(flag, publicIp, locLabel);
                }
            }
        } else {
            IpLookup.Details useV6 = seamV6;
            if (useV6 == null && v6kv != null) {
                String bare6 = ipv6 != null ? ipv6.trim().split("\\s+")[0] : "";
                useV6 = detailsFromKv(ipv6Geo, bare6);
            }
            if (useV6 == null && ipv6 != null && ipv6.contains(":")) {
                String bare6b = ipv6.trim().split("\\s+")[0];
                useV6 = new IpLookup.Details(bare6b, "", "", "", "", "", "",
                    Double.NaN, Double.NaN, IpLookup.Source.API);
            }
            deviceV4Details = null;
            deviceV6Details = useV6;
            if (useV6 != null) {
                // IPv6-only link — the IPv4 slot stays empty so an IPv6 is
                // never presented as an IPv4 address.
                publicIp = "";
                publicIpV6 = useV6.ip;
                publicCountry = useV6.country;
                publicCountryCode = useV6.countryCode;
                publicCity = useV6.city;
                publicIsp = useV6.isp;
            } else {
                publicIp = "";
                publicIpV6 = ipv6 != null ? ipv6 : "";
            }
            if (useV6 != null) {
                String flag6 = countryFlag(publicCountryCode);
                String label6 = publicCity.length() > 0
                    ? (publicCity + (publicCountry.length() > 0 ? ", " + publicCountry : ""))
                    : (publicCountry.length() > 0 ? publicCountry : "IPv6");
                float lat6 = Float.NaN;
                float lon6 = Float.NaN;
                if (!Double.isNaN(useV6.lat) && !Double.isNaN(useV6.lon)) {
                    lat6 = (float) useV6.lat;
                    lon6 = (float) useV6.lon;
                } else if (v6kv != null) {
                    try {
                        if (v6kv.get("lat") != null && v6kv.get("lat").length() > 0) {
                            lat6 = Float.parseFloat(v6kv.get("lat"));
                        }
                        if (v6kv.get("lon") != null && v6kv.get("lon").length() > 0) {
                            lon6 = Float.parseFloat(v6kv.get("lon"));
                        }
                    } catch (NumberFormatException ignored) {
                    }
                }
                boolean coords6 = !Float.isNaN(lat6) && !Float.isNaN(lon6)
                    && !(lat6 == 0f && lon6 == 0f)
                    && lat6 >= -90f && lat6 <= 90f && lon6 >= -180f && lon6 <= 180f;
                if (globeView != null) {
                    if (forcePan && coords6) {
                        globeView.panToExit(lat6, lon6, flag6, publicIpV6, label6);
                    } else if (forcePan && publicCountryCode.length() == 2) {
                        globeView.setExitBadge(flag6, publicIpV6, label6);
                        globeView.panToCountry(publicCountryCode,
                            label6.length() > 0 ? label6 : publicIpV6);
                    } else {
                        globeView.setExitBadge(flag6, publicIpV6, label6);
                    }
                }
            } else if (globeView != null) {
                globeView.setExitBadge("", ipv6, "IPv6");
            }
        }

        if (v4ok && v6ok && publicIpV6 != null && publicIpV6.length() == 0 && ipv6 != null) {
            publicIpV6 = ipv6.trim().split("\\s+")[0];
        }
        updateDeviceIpCard();
        updateGlobeOverlay();
        setNotice(null);
    }

    /** Combined IPv4 + IPv6 public address lookup. */
    private static final class IpLookupResult {
        String v4; // OK\nip=... or ERR
        String v6; // bare IPv6 or empty
        String v6Geo;
        boolean v4Ok;
        boolean v6Ok;
    }

    private IpLookupResult lookupPublicIps(boolean preferTunnel) {
        IpLookupResult r = new IpLookupResult();
        r.v4 = "ERR\nmessage=lookup failed";
        r.v6 = "";

        final String kind = ZeroNodeVpnService.lastKind();
        final boolean isWg = preferTunnel && kind != null
            && ("wireguard".equalsIgnoreCase(kind) || "zeronode".equalsIgnoreCase(kind));
        // WireGuard no longer uses addDisallowedApplication — app sockets ride
        // the TUN, so plain HTTP already sees the exit IP (Windows parity).
        // Outline/Tor still need SOCKS.

        // 1) SOCKS path for Outline / Tor (app excluded from those VPNs)
        int socks = resolveTunnelSocksPort(preferTunnel);
        if (socks > 0) {
            String viaSocks = fetchIpViaSocks(socks);
            if (viaSocks != null && viaSocks.startsWith("OK")) {
                r.v4 = viaSocks;
                r.v4Ok = true;
            }
            String v6s = fetchIpV6ViaSocks(socks);
            if (v6s != null && v6s.contains(":")) {
                r.v6 = v6s;
                r.v6Ok = true;
            }
            if (r.v4Ok || r.v6Ok) return r;
        }

        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        Network net = null;
        if (preferTunnel) {
            for (int i = 0; i < 10 && net == null; i++) {
                net = findVpnNetwork(cm);
                if (net != null) break;
                try {
                    Thread.sleep(200);
                } catch (InterruptedException ignored) {
                }
            }
        } else if (cm != null && Build.VERSION.SDK_INT >= 23) {
            net = cm.getActiveNetwork();
        }

        // 2a) WireGuard: process already routes via TUN — plain fetch first.
        // Also try VPN Network bind as a belt-and-suspenders path.
        if (isWg) {
            // Small settle so handshake + routes are fully in the kernel table
            try {
                Thread.sleep(150);
            } catch (InterruptedException ignored) {
            }
            String v4plain = httpFetchIpDetails(null, true);
            if (v4plain != null && v4plain.startsWith("OK")) {
                r.v4 = v4plain;
                r.v4Ok = true;
            }
            if (!r.v4Ok && net != null) {
                String viaBind = httpFetchIpViaBoundSocket(net);
                if (viaBind != null && viaBind.startsWith("OK")) {
                    r.v4 = viaBind;
                    r.v4Ok = true;
                }
            }
            if (!r.v4Ok && net != null) {
                String v4n = httpFetchIpDetails(net, true);
                if (v4n != null && v4n.startsWith("OK")) {
                    r.v4 = v4n;
                    r.v4Ok = true;
                }
            }
            // Last resort: bind entire process to VPN network for the lookup
            if (!r.v4Ok && net != null && cm != null && Build.VERSION.SDK_INT >= 23) {
                boolean rebound = false;
                try {
                    rebound = cm.bindProcessToNetwork(net);
                    if (rebound) {
                        String v4 = httpFetchIpDetails(null, true);
                        if (v4 != null && v4.startsWith("OK")) {
                            r.v4 = v4;
                            r.v4Ok = true;
                        }
                    }
                } finally {
                    if (rebound) {
                        try {
                            cm.bindProcessToNetwork(null);
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
        } else {
            // 2b) Generic VPN: app is disallowed → must bind to VPN Network
            if (preferTunnel && net == null) {
                r.v4 = "ERR\nmessage=VPN network not visible yet";
                return r;
            }
            if (preferTunnel && net != null) {
                // bindProcessToNetwork FIRST — most reliable on OEMs with disallow
                if (cm != null && Build.VERSION.SDK_INT >= 23) {
                    boolean rebound = false;
                    try {
                        rebound = cm.bindProcessToNetwork(net);
                        if (rebound) {
                            String v4 = httpFetchIpDetails(null, true);
                            if (v4 != null && v4.startsWith("OK")) {
                                r.v4 = v4;
                                r.v4Ok = true;
                            }
                        }
                    } finally {
                        if (rebound) {
                            try {
                                cm.bindProcessToNetwork(null);
                            } catch (Exception ignored) {
                            }
                        }
                    }
                }
                if (!r.v4Ok) {
                    String viaBind = httpFetchIpViaBoundSocket(net);
                    if (viaBind != null && viaBind.startsWith("OK")) {
                        r.v4 = viaBind;
                        r.v4Ok = true;
                    }
                }
            }
            if (!r.v4Ok) {
                String v4 = httpFetchIpDetails(net, preferTunnel);
                if (v4 != null && v4.startsWith("OK")) {
                    r.v4 = v4;
                    r.v4Ok = true;
                }
            }
        }

        String v6 = httpFetchPlainIp(isWg ? null : net, true);
        if (v6 != null && v6.contains(":")) {
            r.v6 = v6;
            r.v6Ok = true;
        }
        if (!r.v4Ok && !r.v6Ok) {
            String any = httpFetchPlainIp(isWg ? null : net, false);
            if (any != null) {
                if (any.contains(":")) {
                    r.v6 = any;
                    r.v6Ok = true;
                } else if (any.indexOf('.') > 0) {
                    r.v4 = "OK\nip=" + any
                        + "\ncountry=\ncountry_code=\ncity=\nlat=0\nlon=0\nisp=";
                    r.v4Ok = true;
                }
            }
        }

        // Windows parity: once we have a confirmed exit IP, reverse-geolocate
        // THAT address (clearnet is fine). Never trust a GeoIP "query" that
        // may have leaked around the tunnel.
        if (r.v4Ok) {
            String ip = kvField(r.v4, "ip");
            if (!looksLikeIp(ip)) {
                Map<String, String> kv = parseKV(r.v4);
                ip = kv.get("ip");
            }
            if (looksLikeIp(ip) && !ip.contains(":")) {
                String geo = reverseGeoForIp(ip);
                if (geo != null && geo.startsWith("OK")) {
                    r.v4 = overwriteIpField(geo, ip);
                }
            }
        }
        if (r.v6Ok) {
            String geo6 = reverseGeoForIp(r.v6);
            if (geo6 != null && geo6.startsWith("OK")) {
                r.v6Geo = overwriteIpField(geo6, r.v6);
            }
        }
        // Family backstop: if an IPv6 address still landed in the IPv4 slot
        // (dual-stack echo host), demote it to IPv6 instead of displaying it
        // as the IPv4 address.
        if (r.v4Ok) {
            String ip = kvField(r.v4, "ip");
            if (ip == null || ip.length() == 0) {
                Map<String, String> kv = parseKV(r.v4);
                ip = kv.get("ip");
            }
            if (ip != null && ip.contains(":")) {
                if (!r.v6Ok) {
                    r.v6 = ip;
                    r.v6Ok = true;
                }
                r.v4 = "ERR\nmessage=IPv6 only";
                r.v4Ok = false;
            }
        }
        return r;
    }

    /**
     * Force traffic onto the VPN {@link Network} via {@link Network#bindSocket}.
     * Works even when the package is addDisallowedApplication — required for
     * real exit-IP on WireGuard.
     */
    private String httpFetchIpViaBoundSocket(Network vpn) {
        if (vpn == null || Build.VERSION.SDK_INT < 21) return null;
        String kv = freeIpApi.lookup("", "bound4", pinnedFetcher(vpn, 0, false));
        if (kv != null && kv.startsWith("OK") && isIpv4Literal(kvField(kv, "ip"))) return kv;
        return null;
    }

    private int resolveTunnelSocksPort(boolean preferTunnel) {
        if (!preferTunnel && !torSocksUp) return 0;
        if (torSocksUp && torSocksPort > 0) return torSocksPort;
        int outline = NativeBridge.outlineSocksPort();
        return outline > 0 ? outline : 0;
    }

    private String fetchIpViaSocks(final int socksPort) {
        String kv = freeIpApi.lookup("", "sock4:" + socksPort, pinnedFetcher(null, socksPort, false));
        if (kv != null && kv.startsWith("OK") && isIpv4Literal(kvField(kv, "ip"))) return kv;
        return null;
    }

    private String fetchIpV6ViaSocks(int socksPort) {
        // Most SOCKS exits are IPv4-only; try anyway via a pinned-IPv6 connection.
        String kv = freeIpApi.lookup("", "sock6:" + socksPort, pinnedFetcher(null, socksPort, true));
        if (kv == null || !kv.startsWith("OK")) return null;
        String ip = kvField(kv, "ip");
        return (ip != null && ip.contains(":")) ? ip : null;
    }

    private String httpFetchIpDetails(Network net, boolean ignoredPreferTunnel) {
        // IPv4 discovery is family-pinned at the socket layer: the TLS
        // connection itself rides IPv4, so the FreeIPAPI caller-IP answer is
        // the public IPv4 even on dual-stack / CGNAT networks. FreeIPAPI is
        // the only endpoint used anywhere in the app.
        String kv = freeIpApi.lookup("", net != null ? "net4" : "plain4",
            pinnedFetcher(net, 0, false));
        if (kv != null && kv.startsWith("OK") && isIpv4Literal(kvField(kv, "ip"))) return kv;
        return "ERR\nmessage=IP lookup failed";
    }

    private static boolean isIpv4Literal(String ip) {
        if (ip == null) return false;
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.length() == 0 || p.length() > 3) return false;
            for (int i = 0; i < p.length(); i++) {
                if (!Character.isDigit(p.charAt(i))) return false;
            }
            try {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) return false;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    private String httpFetchPlainIp(Network net, boolean ipv6Only) {
        String tag = (net != null ? "net" : "plain") + (ipv6Only ? "6" : "4");
        String kv = freeIpApi.lookup("", tag, pinnedFetcher(net, 0, ipv6Only));
        if (kv == null || !kv.startsWith("OK")) return null;
        String ip = kvField(kv, "ip");
        if (ip == null) return null;
        if (ipv6Only) return ip.contains(":") ? ip : null;
        return isIpv4Literal(ip) ? ip : null;
    }

    private String httpGetBody(String urlStr, Network net, int timeoutMs) throws Exception {
        URL url = new URL(urlStr);
        HttpURLConnection conn;
        if (net != null && Build.VERSION.SDK_INT >= 21) {
            conn = (HttpURLConnection) net.openConnection(url);
        } else {
            conn = (HttpURLConnection) url.openConnection();
        }
        conn.setConnectTimeout(timeoutMs);
        conn.setReadTimeout(timeoutMs);
        conn.setUseCaches(false);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("Cache-Control", "no-cache, no-store");
        conn.setRequestProperty("Pragma", "no-cache");
        conn.setRequestProperty("User-Agent", "ZeroNodeVPN/1.0");
        int code = conn.getResponseCode();
        InputStream in = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
        if (in == null) {
            conn.disconnect();
            return null;
        }
        BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(line);
        }
        br.close();
        conn.disconnect();
        return sb.toString().trim();
    }

    private static boolean looksLikeIp(String ip) {
        if (ip == null || ip.length() < 3) return false;
        if (ip.indexOf('<') >= 0 || ip.indexOf(' ') >= 0) return false;
        return ip.indexOf('.') > 0 || ip.indexOf(':') > 0;
    }

    private static Network findVpnNetwork(ConnectivityManager cm) {
        if (cm == null) return null;
        try {
            if (Build.VERSION.SDK_INT >= 23) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        return active;
                    }
                }
            }
            Network best = null;
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null) continue;
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    return n;
                }
                if (best == null) best = n;
            }
            return best;
        } catch (Exception ignored) {
        }
        return null;
    }

    private String httpOrHttpsViaSocks(
        String host, int port, String path, int socksPort, boolean useTls
    ) throws Exception {
        Socket sock = new Socket();
        SSLSocket tlsSock = null;
        try {
            sock.connect(new InetSocketAddress("127.0.0.1", socksPort), 8000);
            sock.setSoTimeout(12000);
            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            byte[] resp = new byte[2];
            readFully(in, resp);
            if (resp[0] != 0x05 || resp[1] != 0x00) {
                throw new Exception("SOCKS auth rejected");
            }
            byte[] hostBytes = host.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(0x05);
            req.write(0x01);
            req.write(0x00);
            req.write(0x03);
            req.write(hostBytes.length);
            req.write(hostBytes);
            req.write((port >> 8) & 0xFF);
            req.write(port & 0xFF);
            out.write(req.toByteArray());
            out.flush();
            byte[] hdr = new byte[4];
            readFully(in, hdr);
            if (hdr[1] != 0x00) {
                throw new Exception("SOCKS connect failed");
            }
            if (hdr[3] == 0x01) readFully(in, new byte[6]);
            else if (hdr[3] == 0x03) {
                int l = in.read();
                readFully(in, new byte[l + 2]);
            } else if (hdr[3] == 0x04) readFully(in, new byte[18]);

            OutputStream httpOut = out;
            InputStream httpIn = in;
            if (useTls) {
                SSLSocketFactory tlsFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                tlsSock = (SSLSocket) tlsFactory.createSocket(sock, host, port, false);
                tlsSock.startHandshake();
                httpOut = tlsSock.getOutputStream();
                httpIn = tlsSock.getInputStream();
            }
            String reqPath = (path == null || path.length() == 0) ? "/" : path;
            String http = "GET " + reqPath + " HTTP/1.0\r\nHost: " + host
                + "\r\nUser-Agent: ZeroNodeVPN/1.0\r\nConnection: close\r\n\r\n";
            httpOut.write(http.getBytes(StandardCharsets.UTF_8));
            httpOut.flush();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = httpIn.read(buf)) >= 0) bos.write(buf, 0, n);
            String full = bos.toString("UTF-8");
            int bodyAt = full.indexOf("\r\n\r\n");
            return bodyAt >= 0 ? full.substring(bodyAt + 4) : full;
        } finally {
            try { if (tlsSock != null) tlsSock.close(); } catch (Exception ignored) {}
            try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private FreeIpApi.Fetcher pinnedFetcher(final Network net, final int socksPort,
        final boolean ipv6) {
        return new FreeIpApi.Fetcher() {
            @Override public String fetch(String url) throws Exception {
                return httpsPinnedFreeIpApi(net, socksPort, ipv6);
            }
        };
    }

    /**
     * FreeIPAPI caller-IP lookup over a connection pinned to one address
     * family: resolve the API host, connect to a literal of the wanted
     * family (direct, VPN-bound, or through SOCKS with a literal target),
     * TLS with SNI plus hostname verification, GET /api/v1/json. The
     * endpoint then reports the caller's address OF THAT FAMILY — the only
     * reliable way to learn the public IPv4 behind CGNAT / dual-stack, with
     * no third-party echo host involved.
     */
    private String httpsPinnedFreeIpApi(Network net, int socksPort, boolean ipv6)
        throws Exception {
        final String host = FreeIpApi.HOST;
        java.net.InetAddress[] addrs;
        try {
            addrs = (net != null && Build.VERSION.SDK_INT >= 21)
                ? net.getAllByName(host)
                : java.net.InetAddress.getAllByName(host);
        } catch (Exception e) {
            if (net != null) addrs = java.net.InetAddress.getAllByName(host);
            else throw e;
        }
        java.net.InetAddress target = null;
        if (addrs != null) {
            for (java.net.InetAddress a : addrs) {
                if ((a instanceof java.net.Inet6Address) == ipv6) {
                    target = a;
                    break;
                }
            }
        }
        if (target == null) throw new Exception(ipv6 ? "no IPv6 route" : "no IPv4 route");
        byte[] raw = target.getAddress();
        Socket sock = new Socket();
        try {
            if (socksPort > 0) {
                sock.connect(new InetSocketAddress("127.0.0.1", socksPort), 8000);
                sock.setSoTimeout(12000);
                OutputStream out = sock.getOutputStream();
                InputStream in = sock.getInputStream();
                out.write(new byte[]{0x05, 0x01, 0x00});
                out.flush();
                byte[] resp = new byte[2];
                readFully(in, resp);
                if (resp[0] != 0x05 || resp[1] != 0x00) {
                    throw new Exception("SOCKS auth rejected");
                }
                ByteArrayOutputStream req = new ByteArrayOutputStream();
                req.write(0x05);
                req.write(0x01);
                req.write(0x00);
                if (raw.length == 4) {
                    req.write(0x01);
                    req.write(raw, 0, 4);
                } else {
                    req.write(0x04);
                    req.write(raw, 0, 16);
                }
                req.write((443 >> 8) & 0xFF);
                req.write(443 & 0xFF);
                out.write(req.toByteArray());
                out.flush();
                byte[] hdr = new byte[4];
                readFully(in, hdr);
                if (hdr[1] != 0x00) throw new Exception("SOCKS connect failed");
                if (hdr[3] == 0x01) readFully(in, new byte[6]);
                else if (hdr[3] == 0x03) {
                    int l = in.read();
                    readFully(in, new byte[l + 2]);
                } else if (hdr[3] == 0x04) readFully(in, new byte[18]);
            } else {
                if (net != null && Build.VERSION.SDK_INT >= 21) net.bindSocket(sock);
                sock.connect(new InetSocketAddress(target, 443), 10000);
                sock.setSoTimeout(10000);
            }
            SSLSocketFactory tlsFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            SSLSocket tlsSock = (SSLSocket) tlsFactory.createSocket(sock, host, 443, false);
            try {
                javax.net.ssl.SSLParameters params = tlsSock.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                tlsSock.setSSLParameters(params);
                tlsSock.startHandshake();
                OutputStream tlsOut = tlsSock.getOutputStream();
                InputStream tlsIn = tlsSock.getInputStream();
                String http = "GET /api/v1/json HTTP/1.0\r\nHost: " + host
                    + "\r\nUser-Agent: ZeroNodeVPN/1.0\r\nConnection: close\r\n\r\n";
                tlsOut.write(http.getBytes(StandardCharsets.UTF_8));
                tlsOut.flush();
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = tlsIn.read(buf)) >= 0) bos.write(buf, 0, n);
                String full = bos.toString("UTF-8");
                int bodyAt = full.indexOf("\r\n\r\n");
                return bodyAt >= 0 ? full.substring(bodyAt + 4) : full;
            } finally {
                try {
                    tlsSock.close();
                } catch (Exception ignored) {
                }
            }
        } finally {
            try {
                sock.close();
            } catch (Exception ignored) {
            }
        }
    }

    /**
     * HTTPS GET with the TCP socket bound to the VPN {@link Network} (TLS on
     * top of the bound socket).
     */
    private String httpsViaBoundSocket(Network vpn, String url) throws Exception {
        URL u = new URL(url);
        String host = u.getHost();
        String path = u.getFile();
        java.net.InetAddress[] addrs;
        try {
            addrs = vpn.getAllByName(host);
        } catch (Exception e) {
            addrs = InetAddress.getAllByName(host);
        }
        if (addrs == null || addrs.length == 0) throw new Exception("DNS failed via VPN");
        java.net.InetAddress target = addrs[0];
        for (java.net.InetAddress a : addrs) {
            if (a instanceof java.net.Inet4Address) {
                target = a;
                break;
            }
        }
        Socket sock = new Socket();
        vpn.bindSocket(sock);
        sock.connect(new InetSocketAddress(target, 443), 10000);
        sock.setSoTimeout(10000);
        SSLSocketFactory tlsFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket tlsSock = (SSLSocket) tlsFactory.createSocket(sock, host, 443, false);
        tlsSock.startHandshake();
        OutputStream tlsOut = tlsSock.getOutputStream();
        InputStream tlsIn = tlsSock.getInputStream();
        String http = "GET " + path + " HTTP/1.0\r\nHost: " + host
            + "\r\nUser-Agent: ZeroNodeVPN/10\r\nConnection: close\r\n\r\n";
        tlsOut.write(http.getBytes(StandardCharsets.UTF_8));
        tlsOut.flush();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = tlsIn.read(buf)) >= 0) bos.write(buf, 0, n);
        tlsSock.close();
        sock.close();
        String full = bos.toString("UTF-8");
        int bodyAt = full.indexOf("\r\n\r\n");
        return bodyAt >= 0 ? full.substring(bodyAt + 4) : full;
    }

    private static void readFully(InputStream in, byte[] buf) throws Exception {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new Exception("EOF");
            off += n;
        }
    }

    private final FreeIpApi freeIpApi = new FreeIpApi(
        new FreeIpApi.Fetcher() {
            @Override public String fetch(String url) throws Exception {
                return httpGetBody(url, null, 10000);
            }
        },
        new FreeIpApi.Clock() {
            @Override public long now() {
                return System.currentTimeMillis();
            }
        }
    );

    /**
     * Reverse-geolocate a confirmed public address through the live API —
     * the same ipwho.is / ip-api.com / ipapi.co chain the Linux and Windows
     * clients use. The query is by address, so it travels over clearnet.
     */
    private String reverseGeoForIp(String ip) {
        return reverseGeoForIp(ip, true);
    }

    private String reverseGeoForIp(String ip, boolean deepArea) {
        String clean = FreeIpApi.normalizeIpLiteral(ip);
        if (!looksLikeIp(clean)) return null;
        IpLookup.Route route = directGeoRoute();
        String geo = deepArea
            ? IpGeoApi.lookup(clean, route)
            : IpGeoApi.lookupBasic(clean, route);
        if (geo != null && geo.startsWith("OK")) {
            return overwriteIpField(geo, clean);
        }
        // Fallback: FreeIPAPI query-by-IP.
        String free = freeIpApi.lookup(clean, "clear", null);
        if (free != null && free.startsWith("OK")) {
            return overwriteIpField(free, clean);
        }
        try {
            String rust = NativeBridge.fetchPublicIp();
            if (rust != null && rust.startsWith("OK")) {
                Map<String, String> kv = parseKV(rust);
                if (clean.equals(kv.get("ip"))) return rust;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /**
     * Clearnet transport for query-by-IP lookups. The address is already
     * public, so the geo answer must not depend on the tunnel being up —
     * same reasoning as the desktop clients' direct client.
     */
    private IpLookup.Route directGeoRoute() {
        Network net = null;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            net = (cm != null && Build.VERSION.SDK_INT >= 23) ? cm.getActiveNetwork() : null;
        } catch (Exception e) {
            net = null;
        }
        final Network active = net;
        return new IpLookup.Route() {
            @Override public String fetch(String url) throws Exception {
                return httpGetBody(url, active, 10000);
            }
        };
    }

    private static String overwriteIpField(String kvBlock, String ip) {
        if (kvBlock == null) return "OK\nip=" + ip;
        String[] lines = kvBlock.split("\n");
        StringBuilder sb = new StringBuilder();
        boolean wrote = false;
        for (String line : lines) {
            if (line.startsWith("ip=")) {
                sb.append("ip=").append(ip).append('\n');
                wrote = true;
            } else {
                sb.append(line).append('\n');
            }
        }
        if (!wrote) {
            if (sb.length() == 0) sb.append("OK\n");
            sb.append("ip=").append(ip).append('\n');
        }
        return sb.toString().trim();
    }

    private static String kvField(String block, String key) {
        if (block == null) return "";
        String prefix = key + "=";
        for (String line : block.split("\n")) {
            if (line.startsWith(prefix)) return line.substring(prefix.length());
        }
        return "";
    }

    private boolean validPendingVpn(PendingVpn p) {
        if (p == null) return false;
        if (ProfileStore.KIND_WG.equals(p.kind) || ProfileStore.KIND_OUTLINE.equals(p.kind)) {
            ProfileStore.Profile profile = ProfileStore.get(this, p.profileId);
            return profile != null && p.kind.equals(profile.kind);
        }
        return "tor".equals(p.kind) || "zeronode".equals(p.kind);
    }

    private void requestVpnPermission() {
        if (disconnecting || !validPendingVpn(pendingVpn)) {
            pendingVpn = null;
            clearPendingVpnPersist();
            connecting = false;
            setNotice("Nothing to connect.");
            return;
        }
        persistPendingVpn(pendingVpn);
        // Must run on UI thread
        if (Looper.myLooper() != Looper.getMainLooper()) {
            handler.post(new Runnable() {
                @Override public void run() { requestVpnPermission(); }
            });
            return;
        }
        try {
            Intent prepare = VpnService.prepare(MainActivity.this);
            if (prepare != null) {
                connecting = true;
                activePhase = "connecting";
                setNotice("Grant VPN permission in the system dialog…");
                setProgressUi(pendingVpn.kind, Math.max(targetProgress, 0.2f),
                    "waiting for VPN permission");
                updateConnectionPill("connecting", pendingVpn.session);
                updatePrimaryButton();
                int code = prefs().getInt("vpn_permission_sequence", VPN_REQUEST_CODE - 1) + 1;
                if (code >= 65535) throw new IllegalStateException("VPN permission request limit reached");
                prefs().edit().putInt("vpn_permission_sequence", code).commit();
                pendingVpn.permissionCode = code;
                persistPendingVpn(pendingVpn);
                startActivityForResult(prepare, code);
            } else {
                // Already granted — start service immediately (do not stay on "permission")
                setProgressUi(pendingVpn.kind, Math.max(targetProgress, 0.35f),
                    "starting VPN service");
                setNotice("Starting " + pendingVpn.kind + "…");
                startPendingVpnService();
            }
        } catch (Exception e) {
            connecting = false;
            clearPendingVpnPersist();
            setNotice("VPN permission error: " + e.getMessage());
            activePhase = "error";
            updateConnectionPill("error", null);
            updatePrimaryButton();
        }
    }

    private void persistPendingVpn(PendingVpn p) {
        if (p == null) return;
        if (!p.profileId.isEmpty() && ProfileStore.get(this, p.profileId) == null) return;
        prefs().edit()
            .putString("pending_profile_id", p.profileId)
            .putInt("pending_permission_code", p.permissionCode)
            .putString("pending_kind", p.kind)
            .putString("pending_session", p.session)
            .putString("pending_profile", p.profile)
            .putString("pending_host", p.host)
            .putString("pending_port", p.port)
            .putString("pending_user", p.user)
            .putString("pending_password", p.password)
            .putString("pending_method", p.method)
            .putString("pending_extra", p.extra)
            .putString("pending_client", p.clientAddress)
            .putString("pending_dns", p.dns)
            .putBoolean("pending_valid", true)
            .commit();
    }

    private void clearPendingVpnPersist() {
        SharedPreferences.Editor edit = prefs().edit();
        for (String key : prefs().getAll().keySet()) {
            if (key.startsWith("pending_")) edit.remove(key);
        }
        edit.commit();
    }

    private void restorePendingVpnIfAny() {
        if (pendingVpn != null) return;
        SharedPreferences p = prefs();
        if (!p.getBoolean("pending_valid", false)) return;
        PendingVpn v = new PendingVpn();
        v.kind = p.getString("pending_kind", "");
        v.profileId = p.getString("pending_profile_id", "");
        v.permissionCode = p.getInt("pending_permission_code", 0);
        v.session = p.getString("pending_session", "ZeroNode");
        v.profile = p.getString("pending_profile", "");
        v.host = p.getString("pending_host", "");
        v.port = p.getString("pending_port", "");
        v.user = p.getString("pending_user", "");
        v.password = p.getString("pending_password", "");
        v.method = p.getString("pending_method", "");
        v.extra = p.getString("pending_extra", "");
        v.clientAddress = p.getString("pending_client", "10.7.0.2");
        v.dns = p.getString("pending_dns", "1.1.1.1");
        if (v.kind != null && v.kind.length() > 0) {
            pendingVpn = v;
        }
    }

    /** True while the status/progress loops are armed (activity started). */
    private boolean polling;

    private final Runnable statusPollLoop = new Runnable() {
        @Override
        public void run() {
            if (!polling) return;
            pollStatus();
            handler.postDelayed(this, STATUS_INTERVAL_MS);
        }
    };

    private int progressAnimTick;

    private final Runnable progressPollLoop = new Runnable() {
        @Override
        public void run() {
            if (!polling) return;
            boolean animating = Math.abs(displayProgress - targetProgress) > 0.0015f;
            if (connecting || animating) {
                if (progressAnimTick == 0 || progressAnimTick % 15 == 0) pollProgress();
                progressAnimTick++;
            } else {
                progressAnimTick = 0;
            }
            if (animating) {
                displayProgress += (targetProgress - displayProgress) * 0.14f;
                if (Math.abs(displayProgress - targetProgress) < 0.003f) {
                    displayProgress = targetProgress;
                }
                applyProgressDisplay();
            }
            long next = (connecting || animating)
                ? 16
                : PROGRESS_IDLE_INTERVAL_MS;
            handler.postDelayed(this, next);
        }
    };

    /**
     * Arm both poll loops once. They are stopped in {@link #onStop()}, so a
     * backgrounded activity stops spawning status threads and re-rendering the
     * progress bar until it is visible again.
     */
    private void startPolling() {
        if (polling) return;
        polling = true;
        handler.removeCallbacks(statusPollLoop);
        handler.removeCallbacks(progressPollLoop);
        handler.postDelayed(statusPollLoop, STATUS_INTERVAL_MS);
        handler.postDelayed(progressPollLoop, PROGRESS_INTERVAL_MS);
    }

    private void stopPolling() {
        polling = false;
        handler.removeCallbacks(statusPollLoop);
        handler.removeCallbacks(progressPollLoop);
    }

    private void scheduleStatusPoll() { startPolling(); }

    private void scheduleProgressPoll() { startPolling(); }

    private void pollStatus() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result = NativeBridge.getStatus();
                final Map<String, String> values = parseKV(result);
                final String tor = NativeBridge.torBootstrap();
                final boolean serviceUp = ZeroNodeVpnService.isRunning();
                final String svcStatus = ZeroNodeVpnService.lastStatus();
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (svcStatus != null && svcStatus.startsWith("ERR") && connecting) {
                            connecting = false;
                            vpnActive = false;
                            activePhase = "error";
                            Map<String, String> ek = parseKV(svcStatus);
                            setNotice("VPN failed: " + nz(ek.get("message")));
                            setProgressUi("error", 0f, nz(ek.get("message")));
                            updateConnectionPill("error", null);
                            updatePrimaryButton();
                            return;
                        }
                        // Trust live service only — never sticky OK after stop
                        boolean wasActive = vpnActive;
                        vpnActive = serviceUp;
                        if (vpnActive && connecting) {
                            connecting = false;
                            activePhase = "connected";
                            targetProgress = Math.max(targetProgress, 1f);
                            updateConnectionPill("connected",
                                pendingVpn != null ? pendingVpn.session : values.get("server_name"));
                            // Auto-refresh exit IP when tunnel becomes active
                            if (!wasActive) {
                                scheduleTunnelIpRefresh();
                            }
                        }
                        String phase = values.get("phase");
                        if (vpnActive && (phase == null || "disconnected".equals(phase))) {
                            phase = "connected";
                        }
                        if (vpnActive && phase != null && !"disconnected".equals(phase)) {
                            activePhase = phase;
                            String serverName = values.get("server_name");
                            if (serverName == null && pendingVpn != null) {
                                serverName = pendingVpn.session;
                            }
                            if (values.get("server_id") != null) {
                                activeServerId = values.get("server_id");
                            }
                            updateConnectionPill(phase, serverName);
                        } else if (!serviceUp && !torSocksUp && !connecting) {
                            if (vpnActive || "connected".equals(activePhase)
                                || "connecting".equals(activePhase)) {
                                // External disconnect (notification / revoke)
                                vpnActive = false;
                                pendingVpn = null;
                                clearPendingVpnPersist();
                                activePhase = "disconnected";
                                targetProgress = 0f;
                                updateConnectionPill("disconnected", null);
                                setProgressUi("idle", 0f, "Idle");
                            } else {
                                activePhase = "disconnected";
                                updateConnectionPill("disconnected", null);
                            }
                        }
                        if (tor != null && tor.startsWith("OK")) {
                            torSocksUp = true;
                            lastTorBootPct = 100;
                            int idx = tor.lastIndexOf(':');
                            if (idx > 0) {
                                try {
                                    String p = tor.substring(idx + 1).replaceAll("[^0-9]", "");
                                    if (p.length() > 0) torSocksPort = Integer.parseInt(p);
                                } catch (Exception ignored) {
                                }
                            }
                        } else if (tor != null && tor.startsWith("BOOTSTRAPPING")) {
                            int pct = parseBootPct(tor);
                            if (pct >= 0) lastTorBootPct = pct;
                            if (torSocksUp && lastTorBootPct >= 0) {
                                torSocksPort = torSocksPort;
                            }
                        } else if (tor != null && tor.startsWith("STOPPED") && !connecting) {
                            // Only clear if we are not mid Tor start
                            if (torSocksUp && !vpnActive) {
                                torSocksUp = false;
                                torSocksPort = 0;
                                lastTorBootPct = -1;
                            }
                        }
                        updatePrimaryButton();
                        updateTorLayers();
                    }
                });
            }
        }, "zn-status").start();
    }

    private void pollProgress() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result = NativeBridge.getProgress();
                final Map<String, String> kv = parseKV(result);
                handler.post(new Runnable() {
                    @Override
                    public void run() {
                        float frac = -1f;
                        try {
                            if (kv.get("fraction") != null) {
                                frac = Float.parseFloat(kv.get("fraction"));
                            }
                        } catch (NumberFormatException ignored) {
                        }
                        String stage = kv.get("stage");
                        String detail = kv.get("detail");

                        // Never drop progress to 0 while connecting (old bug: 62% → 0%)
                        if (connecting || vpnActive || torSocksUp) {
                            if (frac > targetProgress) {
                                targetProgress = frac;
                            }
                            if (vpnActive && targetProgress < 1f && frac >= 0.65f) {
                                targetProgress = 1f;
                                if (detail == null || detail.contains("SOCKS")) {
                                    detail = "system tunnel active";
                                }
                            }
                            if (stage != null && stage.length() > 0) {
                                String label = stage;
                                if (detail != null && detail.length() > 0) {
                                    label = stage + " · " + detail;
                                }
                                if (progressLabel != null) progressLabel.setText(label);
                            }
                        } else {
                            if (frac >= 0f) targetProgress = frac;
                            if (stage == null || stage.isEmpty()) {
                                if (progressLabel != null) progressLabel.setText("Idle");
                                targetProgress = 0f;
                            } else if (progressLabel != null) {
                                progressLabel.setText(stage
                                    + (detail != null && detail.length() > 0 ? " · " + detail : ""));
                            }
                        }
                        applyProgressDisplay();
                    }
                });
            }
        }, "zn-progress").start();
    }

    private void setProgressUi(String stage, float fraction, String detail) {
        // Monotonic while connecting
        float f = Math.max(0f, Math.min(1f, fraction));
        if (isTorSession()) {
            // Tor has no 1-100% bar (the 3-node circuit pill is its progress).
            hideProgressCardNow();
        } else if (connecting || vpnActive || torSocksUp) {
            targetProgress = Math.max(targetProgress, f);
            if (f < 0.995f) showProgressCard();
        } else {
            targetProgress = f;
            if (f <= 0f) hideProgressCardNow();
        }
        if (progressLabel != null) {
            if (detail != null) progressLabel.setText(stage + " · " + detail);
            else progressLabel.setText(stage);
        }
        applyProgressDisplay();
    }

    private void applyProgressDisplay() {
        if (progressBar != null) {
            progressBar.setAccent(isTorSession());
            progressBar.setFraction(displayProgress);
        }
        if (progressPercent != null) {
            int accent = isTorSession() ? 0xFFC084FC : 0xFFE8EAED;
            progressPercent.setTextColor(accent);
            progressPercent.setText(String.format(Locale.US, "%d%%",
                Math.round(displayProgress * 100f)));
        }
        updateTorLayers();
        if (displayProgress >= 0.995f
            && (vpnActive || torSocksUp || "connected".equals(activePhase))) {
            armProgressHide();
        }
    }

    private boolean isTorSession() {
        if (vpnActive || ZeroNodeVpnService.isRunning() || connecting || torSocksUp) {
            String svcKind = ZeroNodeVpnService.lastKind();
            if (svcKind != null && !svcKind.isEmpty()) {
                return "tor".equals(svcKind);
            }
            if (pendingVpn != null && pendingVpn.kind != null && !pendingVpn.kind.isEmpty()) {
                return "tor".equals(pendingVpn.kind);
            }
            if (torSocksUp) return true;
        }
        return protocolIndex == PROTO_TOR;
    }

    private void showProgressCard() {
        if (progressCard == null) return;
        if (isTorSession()) {
            hideProgressCardNow();
            return;
        }
        handler.removeCallbacks(hideProgressAfterSuccess);
        progressHideArmed = false;
        if (progressCard == null) return;
        if (progressBar != null) progressBar.setAccent(isTorSession());
        Drawable hoverBg = progressCard.getBackground();
        if (hoverBg instanceof GradientDrawable) {
            ((GradientDrawable) hoverBg).setStroke(dp(1),
                isTorSession() ? 0x66A855F7 : 0x2AFFFFFF);
        }
        if (progressCard.getVisibility() != View.VISIBLE) {
            progressCard.setAlpha(0f);
            progressCard.setVisibility(View.VISIBLE);
        }
        progressCard.animate().alpha(1f).setDuration(180).start();
    }

    private void hideProgressCardNow() {
        cancelProgressHide();
        if (progressCard == null) return;
        progressCard.animate().cancel();
        progressCard.setAlpha(0f);
        progressCard.setVisibility(View.GONE);
    }

    private void cancelProgressHide() {
        handler.removeCallbacks(hideProgressAfterSuccess);
        progressHideArmed = false;
    }

    private void armProgressHide() {
        if (progressHideArmed) return;
        if (progressCard == null || progressCard.getVisibility() != View.VISIBLE) return;
        progressHideArmed = true;
        handler.postDelayed(hideProgressAfterSuccess, 3000);
    }

    // ─── UI helpers ───────────────────────────────────────────────────────

    void refreshConnectionBadge() {
        updateConnectionPill(activePhase, null);
    }

    private void updateConnectionPill(String phase, String detail) {
        if (phase == null) phase = "disconnected";
        boolean locked = "connected".equals(phase);
        boolean connecting = "connecting".equals(phase);
        boolean error = "error".equals(phase);
        boolean tor = isTorSession();

        // Standard lock shape in every state; only its muted colour changes:
        // disconnected/error/connecting = open muted red (purple while Tor is
        // dialling), VPN connected = closed muted green, Tor = closed purple.
        int tint;
        if (locked) {
            tint = tor ? MUTED_PURPLE : MUTED_GREEN;
        } else if (connecting && tor) {
            tint = MUTED_PURPLE;
        } else {
            tint = MUTED_RED;
        }

        if (lockBadge != null) {
            if (tint != lockGlyphColor || locked != lockGlyphLocked) {
                animateCapsule(tint, locked, tor);
            } else if (lockIcon != null) {
                // Keep the accessibility label in sync even on a repeat call.
                lockIcon.setContentDescription(tor
                    ? (locked ? "Tor connected" : "Tor connecting")
                    : (locked ? "Connected" : "Disconnected"));
            }
            startLockPulse(connecting);
            if (lockStateView != null) {
                if (locked) {
                    lockStateView.setText(tor ? "\u25cf Protected \u00b7 Tor" : "\u25cf Protected");
                    lockStateView.setTextColor(tor ? MUTED_PURPLE : MUTED_GREEN);
                    lockStateView.setVisibility(View.VISIBLE);
                } else if (connecting) {
                    lockStateView.setText(tor ? "\u25cf Connecting Tor" : "\u25cf Connecting");
                    lockStateView.setTextColor(tor ? MUTED_PURPLE : MUTED_RED);
                    lockStateView.setVisibility(View.VISIBLE);
                } else {
                    lockStateView.setVisibility(View.GONE);
                }
            }
        }
        updateRefreshChipState();
        if (connectionPill != null) {
            connectionPill.setVisibility(View.GONE);
        }
        syncConnectionTimer(phase);
        updateGlobeOverlay();
    }

    // ─── Connected-time readout ──────────────────────────────────────────

    /**
     * Keep the connected-time readout in step with the session.
     *
     * <p>The start instant is persisted, so the counter survives an activity
     * restart and keeps counting while the app sits in the background. The
     * tick runs once per second and only while the session is live and the
     * activity is in the foreground.
     */
    private void syncConnectionTimer(String phase) {
        if ("connected".equals(phase)) {
            SharedPreferences p = prefs();
            if (p.getLong(KEY_CONNECTED_AT, 0L) <= 0L) {
                p.edit().putLong(KEY_CONNECTED_AT, System.currentTimeMillis()).commit();
            }
            startConnectionTimer();
        } else if ("disconnected".equals(phase) || "error".equals(phase)) {
            // Keep the recorded start instant while the tunnel is still up —
            // the activity can be rebuilt before the service state arrives.
            if (!ZeroNodeVpnService.isRunning()) {
                prefs().edit().remove(KEY_CONNECTED_AT).commit();
            }
            stopConnectionTimer();
        }
        renderConnectionTimer();
    }

    private void startConnectionTimer() {
        handler.removeCallbacks(connectionTimerTick);
        handler.post(connectionTimerTick);
    }

    private void stopConnectionTimer() {
        handler.removeCallbacks(connectionTimerTick);
    }

    /**
     * Draw the elapsed session time as {@code hhh:mm:ss}. Hours are not
     * wrapped at 24, so 100 hours reads {@code 100:00:00} and longer
     * sessions keep counting up.
     */
    private String formatConnectedTime(long elapsedMs) {
        long total = Math.max(0L, elapsedMs) / 1000L;
        long hours = total / 3600L;
        long minutes = (total % 3600L) / 60L;
        long seconds = total % 60L;
        return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, seconds);
    }

    /** Paint the session clock below the status icon (white-grey), only when live. */
    private void renderConnectionTimer() {
        if (connectionTimerView == null) return;
        long started = prefs().getLong(KEY_CONNECTED_AT, 0L);
        boolean live = started > 0L && isConnectedNow();
        if (!live) {
            if (connectionTimerView.getVisibility() == View.VISIBLE) {
                connectionTimerView.animate().cancel();
                connectionTimerView.animate().alpha(0f).setDuration(120).withEndAction(new Runnable() {
                    @Override public void run() { connectionTimerView.setVisibility(View.GONE); }
                }).start();
            }
            return;
        }
        connectionTimerView.setText(formatConnectedTime(System.currentTimeMillis() - started));
        if (connectionTimerView.getVisibility() != View.VISIBLE) {
            connectionTimerView.setVisibility(View.VISIBLE);
            connectionTimerView.setAlpha(0f);
            connectionTimerView.animate().alpha(1f).setDuration(180).start();
        }
    }

    /** True while a session is actually up (not merely connecting). */
    private boolean isConnectedNow() {
        return "connected".equals(activePhase)
            || (!connecting && (vpnActive || torSocksUp));
    }

    private boolean isLowMemory() {
        try {
            android.app.ActivityManager am =
                (android.app.ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) return false;
            android.app.ActivityManager.MemoryInfo mi =
                new android.app.ActivityManager.MemoryInfo();
            am.getMemoryInfo(mi);
            return mi.lowMemory;
        } catch (Exception ignored) {
            return false;
        }
    }

    /**
     * Gentle breathing while connecting: only the capsule's overall opacity
     * moves (0.78 ↔ 1.0), so the haze stays hazy and the glyph stays crisp.
     * The old channel maths collapsed the fill alpha to 1/255 and made the
     * whole capsule vanish; this cannot.
     */
    private void startLockPulse(boolean pulse) {
        if (lockBadge == null) return;
        if (!pulse) {
            if (lockPulse != null) {
                lockPulse.cancel();
                lockPulse = null;
            }
            lockBadge.setAlpha(1f);
            return;
        }
        if (lockPulse != null && lockPulse.isRunning()) return;
        lockPulse = ValueAnimator.ofFloat(0f, 1f);
        lockPulse.setDuration(480L);
        lockPulse.setRepeatMode(ValueAnimator.REVERSE);
        lockPulse.setRepeatCount(ValueAnimator.INFINITE);
        lockPulse.setInterpolator(new AccelerateDecelerateInterpolator());
        lockPulse.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override public void onAnimationUpdate(ValueAnimator animator) {
                float f = (Float) animator.getAnimatedValue();
                lockBadge.setAlpha(0.78f + 0.22f * f);
            }
        });
        lockPulse.start();
    }

    void setNotice(String text) {
        if (text == null || text.isEmpty()) {
            statusBanner.setVisibility(View.GONE);
        } else {
            statusBanner.setText(text);
            statusBanner.setVisibility(View.VISIBLE);
        }
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    /**
     * Saved protocol tab, with the one-time v0.4.34 order remap. Old stored
     * values went through the legacy restore mapping (0=WireGuard,
     * 1=Outline, 2=Tor); new order is Tor=0, WireGuard=1, Outline=2. A fresh
     * install (no stored value) defaults to Tor.
     */
    private int readSavedProtocolIndex() {
        SharedPreferences p = prefs();
        if (!p.contains("protocol_index")) {
            p.edit().putBoolean("protocol_order_v434_migrated", true).commit();
            return PROTO_TOR;
        }
        int idx = p.getInt("protocol_index", PROTO_TOR);
        if (!p.getBoolean("protocol_order_v434_migrated", false)) {
            int old;
            if (idx == 1) old = 0;
            else if (idx == 2) old = 1;
            else if (idx >= 3) old = 2;
            else old = idx;
            idx = old == 0 ? PROTO_WIREGUARD
                : old == 1 ? PROTO_OUTLINE : PROTO_TOR;
            p.edit().putInt("protocol_index", idx)
                .putBoolean("protocol_order_v434_migrated", true).commit();
        }
        if (idx < 0 || idx >= PROTOCOLS.length) idx = PROTO_TOR;
        return idx;
    }

    private void restoreSavedProtocol() {
        migrateLegacyProfilesOnce();
        int idx = readSavedProtocolIndex();
        if (idx != protocolIndex) selectProtocol(idx);
    }

    /** One-shot: lift old single-box prefs into the profile database. */
    private void migrateLegacyProfilesOnce() {
        SharedPreferences p = prefs();
        if (p.getBoolean("profile_db_migrated_v1", false)) return;
        SharedPreferences.Editor ed = p.edit();
        String wg = p.getString("wg_profile", "");
        if (wg != null && wg.trim().length() > 20) {
            ProfileStore.save(this, null, ProfileStore.KIND_WG, "Imported WireGuard", wg, "", "", "");
        }
        String ol = p.getString("outline_key", "");
        if (ol != null && ol.trim().length() > 8) {
            ProfileStore.save(this, null, ProfileStore.KIND_OUTLINE, "Imported Outline", ol, "", "", "");
        }
        // PPTP intentionally not migrated — removed from Android client
        ed.putBoolean("profile_db_migrated_v1", true).commit();
    }

    private void saveCurrentFields() {
        SharedPreferences.Editor ed = prefs().edit();
        if (protocolIndex == PROTO_WIREGUARD && profileInput != null) {
            ed.putString("wg_profile", textOf(profileInput));
        } else if (protocolIndex == PROTO_OUTLINE && profileInput != null) {
            ed.putString("outline_key", textOf(profileInput));
        }
        ed.commit();
    }

    private File writeTempProfile(String name, String content) {
        File dir = new File(getFilesDir(), "profiles");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        File f = new File(dir, name);
        try {
            FileOutputStream out = new FileOutputStream(f);
            out.write(content.getBytes(StandardCharsets.UTF_8));
            out.close();
        } catch (Exception e) {
            setNotice("Could not write profile: " + e.getMessage());
        }
        return f;
    }

    private void pasteInto(EditText field) {
        if (field == null) return;
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm == null || !cm.hasPrimaryClip()) return;
        ClipData clip = cm.getPrimaryClip();
        if (clip == null || clip.getItemCount() == 0) return;
        CharSequence t = clip.getItemAt(0).coerceToText(this);
        if (t != null) field.setText(t);
    }

    private static String textOf(EditText e) {
        return e == null || e.getText() == null ? "" : e.getText().toString();
    }

    private List<ServerInfo> parseServers(String result) {
        List<ServerInfo> list = new ArrayList<>();
        Map<String, String> kv = parseKV(result);
        if (!"OK".equals(kv.get("status"))) return list;
        int count;
        try {
            count = Integer.parseInt(kv.get("count") != null ? kv.get("count") : "0");
        } catch (NumberFormatException e) {
            return list;
        }
        for (int i = 0; i < count; i++) {
            String prefix = "server." + i + ".";
            ServerInfo s = new ServerInfo();
            s.id = nz(kv.get(prefix + "id"));
            s.name = nz(kv.get(prefix + "name"));
            s.countryCode = nz(kv.get(prefix + "country_code"));
            s.countryName = nz(kv.get(prefix + "country_name"));
            s.endpoint = nz(kv.get(prefix + "endpoint"));
            s.wireguardEndpoint = nz(kv.get(prefix + "wireguard_endpoint"));
            s.hasPassword = "true".equals(kv.get(prefix + "has_password"));
            s.online = "true".equals(kv.get(prefix + "online"));
            list.add(s);
        }
        return list;
    }

    private Map<String, String> parseKV(String result) {
        Map<String, String> values = new HashMap<>();
        if (result == null || result.isEmpty()) {
            values.put("status", "ERR");
            values.put("message", "Empty response.");
            return values;
        }
        String[] lines = result.split("\n");
        values.put("status", lines[0]);
        for (int i = 1; i < lines.length; i++) {
            int eq = lines[i].indexOf('=');
            if (eq > 0) {
                values.put(lines[i].substring(0, eq), lines[i].substring(eq + 1));
            }
        }
        return values;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private String countryFlag(String code) {
        if (code == null || code.length() != 2) return "◎";
        int first = Character.codePointAt(code.toUpperCase(Locale.US), 0) - 'A' + 0x1F1E6;
        int second = Character.codePointAt(code.toUpperCase(Locale.US), 1) - 'A' + 0x1F1E6;
        return new String(Character.toChars(first)) + new String(Character.toChars(second));
    }

    private String maskEndpoint(String endpoint) {
        int colon = endpoint.lastIndexOf(':');
        String host = colon > 0 ? endpoint.substring(0, colon) : endpoint;
        String[] parts = host.split("\\.");
        if (parts.length == 4) return parts[0] + "." + parts[1] + ".•••.•••";
        return "•••.•••.•••.•••";
    }

    private LinearLayout softSection() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(12), dp(16), dp(12));
        // No heavy border — seamless sections with padding only
        return card;
    }

    private TextView sectionTitle(String text, int color) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextColor(color);
        t.setTextSize(13);
        t.setTypeface(null, Typeface.BOLD);
        return t;
    }

    private TextView muted(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextColor(0xFF888888);
        t.setTextSize(11);
        t.setPadding(0, dp(2), 0, dp(2));
        return t;
    }

    private EditText singleLine(String hint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setTextColor(Color.WHITE);
        e.setHintTextColor(0xFF666666);
        e.setTextSize(13);
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(8));
        bg.setColor(0xFF1A1D24);
        e.setBackground(bg);
        LinearLayout.LayoutParams lp = mw();
        lp.topMargin = dp(6);
        e.setLayoutParams(lp);
        return e;
    }

    /**
     * Password field + drawn eye toggle (open = hidden, slashed = visible).
     */
    private View passwordRow(final EditText field) {
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setSingleLine(true);
        field.setPadding(dp(12), dp(10), dp(4), dp(10));
        field.setBackgroundColor(Color.TRANSPARENT);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(8));
        bg.setColor(0xFF1A1D24);
        row.setBackground(bg);
        row.setPadding(0, 0, dp(4), 0);
        LinearLayout.LayoutParams rlp = mw();
        rlp.topMargin = dp(6);
        row.setLayoutParams(rlp);

        row.addView(field, new LinearLayout.LayoutParams(0, vw(), 1f));

        final EyeToggleView eye = new EyeToggleView(this);
        eye.setContentDescription("Show password");
        final boolean[] shown = {false};
        eye.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                shown[0] = !shown[0];
                int start = field.getSelectionStart();
                int end = field.getSelectionEnd();
                if (shown[0]) {
                    field.setInputType(InputType.TYPE_CLASS_TEXT
                        | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
                    eye.setRevealed(true);
                    eye.setContentDescription("Hide password");
                } else {
                    field.setInputType(InputType.TYPE_CLASS_TEXT
                        | InputType.TYPE_TEXT_VARIATION_PASSWORD);
                    eye.setRevealed(false);
                    eye.setContentDescription("Show password");
                }
                try {
                    field.setSelection(Math.max(0, start), Math.max(0, end));
                } catch (Exception ignored) {
                }
            }
        });
        row.addView(eye, dp(44), dp(40));
        return row;
    }

    /** Vector eye icon — open (password hidden) or slashed (password visible). */
    private static final class EyeToggleView extends View {
        private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path lid = new Path();
        private boolean revealed;

        EyeToggleView(Context ctx) {
            super(ctx);
            setClickable(true);
            setFocusable(true);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(dp(ctx, 6));
            bg.setColor(0xFF252A33);
            setBackground(bg);
            stroke.setStyle(Paint.Style.STROKE);
            stroke.setStrokeCap(Paint.Cap.ROUND);
            stroke.setStrokeJoin(Paint.Join.ROUND);
            fill.setStyle(Paint.Style.FILL);
        }

        void setRevealed(boolean on) {
            revealed = on;
            invalidate();
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth();
            float h = getHeight();
            float d = getResources().getDisplayMetrics().density;
            float cx = w * 0.5f;
            float cy = h * 0.5f;
            float ew = Math.min(w, h) * 0.28f;
            float eh = ew * 0.58f;
            int color = revealed ? 0xFFE8EAED : 0xFFC8CDD3;
            stroke.setColor(color);
            fill.setColor(color);
            stroke.setStrokeWidth(Math.max(1.6f, d * 1.35f));

            lid.reset();
            lid.moveTo(cx - ew, cy);
            lid.quadTo(cx, cy - eh, cx + ew, cy);
            lid.quadTo(cx, cy + eh, cx - ew, cy);
            lid.close();
            c.drawPath(lid, stroke);
            c.drawCircle(cx, cy, eh * 0.38f, fill);

            if (revealed) {
                stroke.setStrokeWidth(Math.max(1.8f, d * 1.5f));
                c.drawLine(cx - ew * 0.92f, cy + eh * 0.95f,
                    cx + ew * 0.92f, cy - eh * 0.95f, stroke);
            }
        }

        private static int dp(Context ctx, int v) {
            return Math.round(v * ctx.getResources().getDisplayMetrics().density);
        }
    }

    private View profileActionButton(int iconKind, String desc, int color, View.OnClickListener l) {
        ImageView v = Icons.of(this, iconKind, Color.WHITE);
        v.setContentDescription(desc);
        v.setClickable(true);
        v.setFocusable(true);
        v.setFocusableInTouchMode(false);
        v.setDuplicateParentStateEnabled(false);
        v.setBackground(null);
        v.setPadding(dp(8), dp(8), dp(8), dp(8));
        v.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        v.setAdjustViewBounds(false);
        v.setOnClickListener(l);

        return v;
    }

    private Button compactButton(String text, View.OnClickListener l) {
        Button b = secondaryButton(text);
        b.setTextSize(11);
        b.setOnClickListener(l);
        b.setPadding(dp(8), dp(4), dp(8), dp(4));
        return b;
    }

    private EditText scrollableProfile(String hint, int minLines) {
        EditText e = singleLine(hint);
        e.setSingleLine(false);
        e.setMinLines(minLines);
        e.setMaxLines(Integer.MAX_VALUE);
        e.setGravity(Gravity.TOP | Gravity.START);
        e.setTypeface(Typeface.MONOSPACE);
        e.setTextSize(11);
        e.setPadding(dp(12), dp(10), dp(14), dp(10));
        e.setVerticalScrollBarEnabled(false);
        e.setHorizontalScrollBarEnabled(false);
        e.setOverScrollMode(View.OVER_SCROLL_NEVER);
        return e;
    }

    private View wrapScrollable(EditText e, int maxHeight) {
        final SleekScrollView sv = new SleekScrollView(this);
        sv.setFillViewport(true);
        LinearLayout.LayoutParams outer = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, maxHeight
        );
        outer.topMargin = dp(6);
        sv.setLayoutParams(outer);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(8));
        bg.setColor(0xFF1A1D24);
        bg.setStroke(dp(1), 0x22FFFFFF);
        sv.setBackground(bg);
        e.setBackgroundColor(Color.TRANSPARENT);
        e.setLayoutParams(new ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ));
        sv.addView(e);
        return sv;
    }

    private LinearLayout threeButtons(Button a, Button b, Button c) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(8), 0, 0);
        // Compact secondary actions (Import / Paste / Save)
        if (a != null) {
            a.setTextSize(11);
            row.addView(a, new LinearLayout.LayoutParams(0, dp(38), 1f));
        }
        if (b != null) {
            b.setTextSize(11);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(38), 1f);
            lp.leftMargin = dp(6);
            row.addView(b, lp);
        }
        if (c != null) {
            c.setTextSize(11);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(38), 1f);
            lp.leftMargin = dp(6);
            row.addView(c, lp);
        }
        return row;
    }

    private Button actionBtn(String text, View.OnClickListener l) {
        Button b = accentButton(text);
        b.setOnClickListener(l);
        return b;
    }

    private Button accentButton(String text) {
        Button btn = new Button(this);
        styleButton(btn, text, 0xFFE8EAED, Color.BLACK);
        return btn;
    }

    private Button secondaryButton(String text) {
        Button btn = new Button(this);
        styleButton(btn, text, 0xFFE8EDF2, Color.BLACK);
        return btn;
    }

    private Button dangerButton(String text) {
        Button btn = new Button(this);
        styleButton(btn, text, 0xFF22252C, Color.WHITE);
        return btn;
    }

    private void styleButton(Button btn, String text, int bgColor, int fg) {
        btn.setText(text);
        btn.setTextColor(fg);
        btn.setTextSize(12);
        btn.setAllCaps(false);
        // Centre the label optically — default font padding makes short labels
        // sit low inside the squircle.
        btn.setIncludeFontPadding(false);
        btn.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(10));
        bg.setColor(bgColor);
        btn.setBackground(bg);
        btn.setPadding(dp(8), dp(6), dp(8), dp(6));
        btn.setMinimumHeight(0);
        btn.setMinHeight(0);
        btn.setMinWidth(0);
        btn.setMinimumWidth(0);
        btn.setStateListAnimator(null);
        btn.setOnTouchListener(new View.OnTouchListener() {
            @Override
            public boolean onTouch(View v, android.view.MotionEvent event) {
                int action = event.getActionMasked();
                if (action == android.view.MotionEvent.ACTION_DOWN) {
                    v.animate().scaleX(0.97f).scaleY(0.97f).setDuration(70).start();
                } else if (action == android.view.MotionEvent.ACTION_UP
                    || action == android.view.MotionEvent.ACTION_CANCEL) {
                    v.animate().scaleX(1f).scaleY(1f).setDuration(110).start();
                }
                return false;
            }
        });
    }

    int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density);
    }

    private static int vw() {
        return ViewGroup.LayoutParams.WRAP_CONTENT;
    }

    private static LinearLayout.LayoutParams mw() {
        return new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        );
    }

    private static LinearLayout.LayoutParams mw(int height) {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, height);
    }

    private static LinearLayout.LayoutParams mm() {
        return new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        );
    }

    static final class PencilEditView extends View {
        private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path path = new Path();
        private final RectF rect = new RectF();

        PencilEditView(Context ctx) {
            super(ctx);
            setClickable(true);
            setFocusable(true);
            setPadding(dp(ctx, 6), dp(ctx, 6), dp(ctx, 6), dp(ctx, 6));
            fill.setStyle(Paint.Style.FILL);
            stroke.setStyle(Paint.Style.STROKE);
            stroke.setStrokeCap(Paint.Cap.ROUND);
            stroke.setStrokeJoin(Paint.Join.ROUND);
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth();
            float h = getHeight();
            float s = Math.min(w, h);
            float cx = w * 0.5f;
            float cy = h * 0.5f;
            c.save();
            c.rotate(-45f, cx, cy);
            float hw = s * 0.09f;
            // eraser
            fill.setColor(0xFFD8DDE3);
            rect.set(cx - hw, cy - s * 0.34f, cx + hw, cy - s * 0.22f);
            c.drawRoundRect(rect, hw * 0.55f, hw * 0.55f, fill);
            // ferrule
            fill.setColor(0xFFD8DEE4);
            rect.set(cx - hw, cy - s * 0.22f, cx + hw, cy - s * 0.16f);
            c.drawRect(rect, fill);
            stroke.setColor(0xFF9AA3AD);
            stroke.setStrokeWidth(Math.max(1f, s * 0.018f));
            c.drawLine(cx - hw, cy - s * 0.205f, cx + hw, cy - s * 0.205f, stroke);
            c.drawLine(cx - hw, cy - s * 0.175f, cx + hw, cy - s * 0.175f, stroke);
            // barrel
            fill.setColor(0xFFB8BDC4);
            path.reset();
            path.moveTo(cx - hw, cy - s * 0.16f);
            path.lineTo(cx + hw, cy - s * 0.16f);
            path.lineTo(cx + hw * 0.92f, cy + s * 0.10f);
            path.lineTo(cx - hw * 0.92f, cy + s * 0.10f);
            path.close();
            c.drawPath(path, fill);
            fill.setColor(0xFFE8EAED);
            path.reset();
            path.moveTo(cx - hw * 0.18f, cy - s * 0.16f);
            path.lineTo(cx + hw, cy - s * 0.16f);
            path.lineTo(cx + hw * 0.92f, cy + s * 0.10f);
            path.lineTo(cx + hw * 0.10f, cy + s * 0.10f);
            path.close();
            c.drawPath(path, fill);
            // wood
            fill.setColor(0xFFE6C28A);
            path.reset();
            path.moveTo(cx - hw * 0.92f, cy + s * 0.10f);
            path.lineTo(cx + hw * 0.92f, cy + s * 0.10f);
            path.lineTo(cx, cy + s * 0.28f);
            path.close();
            c.drawPath(path, fill);
            // graphite
            fill.setColor(0xFF1A1D22);
            path.reset();
            path.moveTo(cx - hw * 0.28f, cy + s * 0.22f);
            path.lineTo(cx + hw * 0.28f, cy + s * 0.22f);
            path.lineTo(cx, cy + s * 0.32f);
            path.close();
            c.drawPath(path, fill);
            c.restore();
        }

        private static int dp(Context ctx, int v) {
            return (int) (v * ctx.getResources().getDisplayMetrics().density);
        }
    }

    static final class RoundSpinnerView extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private float angle;
        private boolean running;
        private final Runnable tick = new Runnable() {
            @Override public void run() {
                if (!running || getVisibility() != VISIBLE) return;
                angle = (angle + 10f) % 360f;
                invalidate();
                postDelayed(this, 16);
            }
        };

        RoundSpinnerView(Context ctx) {
            super(ctx);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setColor(0xCCD8DDE3);
            trackPaint.setStyle(Paint.Style.STROKE);
            trackPaint.setStrokeCap(Paint.Cap.ROUND);
            trackPaint.setColor(0x668A9098);
        }

        @Override
        protected void onAttachedToWindow() {
            super.onAttachedToWindow();
            start();
        }

        @Override
        protected void onDetachedFromWindow() {
            running = false;
            removeCallbacks(tick);
            super.onDetachedFromWindow();
        }

        @Override
        public void setVisibility(int visibility) {
            super.setVisibility(visibility);
            if (visibility == VISIBLE) start();
            else {
                running = false;
                removeCallbacks(tick);
            }
        }

        private void start() {
            if (running || getVisibility() != VISIBLE) return;
            running = true;
            post(tick);
        }

        @Override
        protected void onDraw(Canvas c) {
            float s = Math.min(getWidth(), getHeight());
            if (s <= 0f) return;
            float w = Math.max(1.6f, s * 0.16f);
            paint.setStrokeWidth(w);
            trackPaint.setStrokeWidth(w);
            float p = w;
            c.drawArc(p, p, getWidth() - p, getHeight() - p, 0f, 360f, false, trackPaint);
            c.drawArc(p, p, getWidth() - p, getHeight() - p, angle, 92f, false, paint);
        }
    }

    static final class GreenSwitch extends View {
        interface OnToggle {
            void onToggle(boolean on);
        }

        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private boolean on;
        private OnToggle listener;

        GreenSwitch(Context ctx) {
            super(ctx);
            setClickable(true);
            setFocusable(true);
            setOnClickListener(new OnClickListener() {
                @Override public void onClick(View v) {
                    if (!isEnabled()) return;
                    setOn(!on, true);
                    if (listener != null) listener.onToggle(on);
                }
            });
        }

        void setOn(boolean value, boolean animate) {
            on = value;
            invalidate();
        }

        void setOnToggle(OnToggle l) {
            listener = l;
        }

        @Override
        protected void onDraw(Canvas c) {
            float w = getWidth();
            float h = getHeight();
            float r = h * 0.5f;
            paint.setColor(on ? 0xFFE8EAED : 0xFF2A2F38);
            c.drawRoundRect(0, 0, w, h, r, r, paint);
            float thumb = h - 6f;
            float x = on ? (w - thumb - 3f) : 3f;
            paint.setColor(on ? 0xFF111318 : 0xFFE8EAED);
            c.drawCircle(x + thumb * 0.5f, h * 0.5f, thumb * 0.5f, paint);
        }
    }

    static final class CyberProgressBar extends View {
        private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint edgePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final RectF rect = new RectF();
        private float fraction;
        private boolean tor;

        CyberProgressBar(android.content.Context context) {
            super(context);
            trackPaint.setColor(0x6612181C);
            edgePaint.setStyle(Paint.Style.STROKE);
            edgePaint.setStrokeWidth(1.2f);
            edgePaint.setColor(0x33FFFFFF);
        }

        void setAccent(boolean torAccent) {
            if (tor == torAccent) return;
            tor = torAccent;
            edgePaint.setColor(tor ? 0x66A855F7 : 0x33FFFFFF);
            invalidate();
        }

        void setFraction(float f) {
            fraction = Math.max(0f, Math.min(1f, f));
            invalidate();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth();
            float h = getHeight();
            if (w <= 0f || h <= 0f) return;
            float r = h * 0.5f;
            rect.set(1, 1, w - 1, h - 1);
            canvas.drawRoundRect(rect, r, r, trackPaint);
            if (fraction > 0.001f) {
                float fillW = Math.max(h, (w - 2) * fraction);
                rect.set(1, 1, fillW, h - 1);
                int[] colors = tor
                    ? new int[]{0xCC6B21A8, 0xFFA855F7, 0xFFD8B4FE}
                    : new int[]{0xCC6B7280, 0xFFE8EAED, 0xFFFFFFFF};
                fillPaint.setShader(new LinearGradient(
                    0, 0, fillW, 0,
                    colors,
                    new float[]{0f, 0.55f, 1f},
                    Shader.TileMode.CLAMP
                ));
                canvas.drawRoundRect(rect, r, r, fillPaint);
                fillPaint.setShader(null);
            }
            rect.set(1, 1, w - 1, h - 1);
            canvas.drawRoundRect(rect, r, r, edgePaint);
        }
    }

    static final class ServerInfo {
        String id = "";
        String name = "";
        String countryCode = "";
        String countryName = "";
        String endpoint = "";
        String wireguardEndpoint = "";
        boolean hasPassword;
        boolean online;
    }

    static final class PendingVpn {
        String kind;
        String session;
        String clientAddress = "10.7.0.2";
        String dns = "1.1.1.1";
        String profile = "";
        String profileId = "";
        int permissionCode;
        String host = "";
        String port = "";
        String user = "";
        String password = "";
        String method = "";
        String extra = "";

        static PendingVpn wireguard(String path, String endpoint, String clientIp) {
            PendingVpn p = new PendingVpn();
            p.kind = "wireguard";
            p.session = "WireGuard";
            p.profile = path;
            p.host = endpoint != null ? endpoint : "";
            p.clientAddress = clientIp != null && clientIp.length() > 0 ? clientIp : "10.8.0.2";
            return p;
        }

        static PendingVpn outline(String host, String port, String password, String method, String key) {
            PendingVpn p = new PendingVpn();
            p.kind = "outline";
            p.session = "Outline";
            p.host = host != null ? host : "";
            p.port = port != null ? port : "";
            p.password = password != null ? password : "";
            p.method = method != null ? method : "";
            p.profile = key != null ? key : "";
            p.clientAddress = "10.9.0.2";
            return p;
        }

        static PendingVpn tor() {
            PendingVpn p = new PendingVpn();
            p.kind = "tor";
            p.session = "Tor";
            p.clientAddress = "10.10.0.2";
            return p;
        }

        static PendingVpn zeronode(String profile, String clientIp, String name) {
            PendingVpn p = new PendingVpn();
            p.kind = "zeronode";
            p.session = name != null ? name : "ZeroNode";
            p.profile = profile != null ? profile : "";
            if (clientIp != null && clientIp.length() > 0) p.clientAddress = clientIp;
            return p;
        }
    }
}
