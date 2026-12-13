package io.zeronode.vpn.globe;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.AttributeSet;
import android.view.Choreographer;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Windows-parity globe (apps/client/src/globe):
 * - Same lat/lng → unit-sphere math as lat_lng_to_vec3 in mod.rs
 * - Full countries_50m.geojson borders (no dummy/low-res substitute)
 * - Dark sphere + neon green borders, drag orbit + inertia, pinch zoom,
 *   pan-to-location with auto zoom/tilt (COUNTRY_FOCUS_ZOOM = 2.55)
 */
public final class GlobeView extends View {
    public static volatile boolean FORCE_2D;
    /** 2D (light) map: equirectangular, dark-grey ocean, mid-grey land, subtle borders. */
    static final int MAP_OCEAN = 0xFF121212;
    static final int MAP_LAND = 0xFF333333;
    static final int MAP_BORDER = 0xFF555555;
    static final int MAP_GRID = 0xFF22314A;
    static final int MAP_EQ = 0xFF34506E;
    private static final int BODY = 0xFF121416;
    private static final int BORDER = 0x8CD8DDE3; // green * ~0.55
    private static final int RIM = 0x40FFFFFF;
    private static final int HALO = 0x12FFFFFF;
    private static final int BEACON = 0xFFE8EAED;

    /**
     * Base orbit gain at zoom=1. Drag is divided by zoom so a pinch-in
     * (close-up) does not whip the globe around, and pinch-out stays usable.
     */
    private static final float ORBIT_DRAG = 0.0034f;
    private static final float MIN_ZOOM = 0.70f;
    /** Maximum 3D camera zoom (raised ~10% from 7.2). Every location focus flies here. */
    public static final float MAX_ZOOM = 7.9f;
    /**
     * 2D flat map limits. The map uses a "cover" fit (see
     * {@link #mapBaseScale}), so at zoom 1.0 the land spans the full height
     * and width of the view — there is never a dark bar above or below.
     */
    private static final float MAP_MIN_ZOOM = 1.0f;
    private static final float MAP_MAX_ZOOM = 9.9f;
    /** Legacy focus constants kept for call-site compatibility; live code uses maxZoom(). */
    private static final float COUNTRY_FOCUS_ZOOM = 2.55f;
    private static final float CITY_FOCUS_ZOOM = 2.85f;
    // The globe and the pin share cy, so keep the sphere centred and the
    // green dot lands exactly on the screen centre when panned to.
    private static final float GLOBE_CENTER_Y_OFFSET = 0.0f;

    private final Paint bodyPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint rimPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint haloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint borderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pinPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    /** Soft beacon halo — a fuzzy ring, not a hard radar sweep. */
    private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint atmPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private float rotY;
    private float rotX;
    private float zoom = 1f;

    private float mapCenterLon = 20f;
    private float mapCenterLat = 20f;
    private float mapVelLon;
    private float mapVelLat;
    private float[][] latLonRings;
    private boolean latLonReady;
    private float[] ringMinLat, ringMaxLat, ringAvgLon, ringLonSpan;
    private float[] unwScratch = new float[4096];
    private long lastTapMs;
    private float lastTapX, lastTapY;
    private static final float MAP_CACHE_SCALE = 0.75f;
    private final Paint oceanPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint landPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint gridPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint eqPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mapBorderPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final android.graphics.Path mapPath = new android.graphics.Path();
    private Bitmap mapCache;
    private Canvas mapCacheCanvas;
    private boolean mapCacheValid;
    private float cacheMapLon = Float.NaN, cacheMapLat = Float.NaN, cacheMapZoom = Float.NaN;
    private int mapCacheW, mapCacheH;

    private float velY;
    private float velX;
    private boolean dragging;
    private float lastX;
    private float lastY;
    private long lastMoveMs;

    private boolean panActive;
    private long panStartMs;
    private float panStartY, panStartX, panStartZoom;
    private float panTargetY, panTargetX, panTargetZoom = COUNTRY_FOCUS_ZOOM;

    private float pinLat = Float.NaN;
    private float pinLon = Float.NaN;
    private String pinLabel = "";
    /** Flag emoji shown near the pin (Windows-style exit badge). */
    private String pinFlag = "";
    /** IPv4 shown under the pin label. */
    private String pinIp = "";
    private String pinCity = "";

    /** Tap callbacks: pin/dot press and plain-map tap (for dismissing popovers). */
    public interface OnPinTapListener {
        void onPinTap();
        void onGlobeTap();
    }
    private OnPinTapListener pinTapListener;
    private float pinScreenX = Float.NaN;
    private float pinScreenY = Float.NaN;
    private float pinTapRadiusPx;
    private float tapDownX;
    private float tapDownY;
    private long tapDownMs;
    /** Solid location-dot colour: grey idle, green VPN, purple Tor (set by host). */
    private int pinColor = 0xFF9AA3AD;

    public void setOnPinTapListener(OnPinTapListener listener) {
        pinTapListener = listener;
    }

    public void setPinColor(int color) {
        pinColor = color;
        invalidate();
    }

    public boolean hasPin() {
        return !Float.isNaN(pinLat) && !Float.isNaN(pinLon)
            && !Float.isNaN(pinScreenX) && !Float.isNaN(pinScreenY);
    }

    private final Map<String, float[]> centroids = new HashMap<>();

    /**
     * Closed country rings on the unit sphere. Each ring is xyz triplets
     * (every vertex — no stride). Drawn as a continuous Path so coasts stay
     * smooth instead of squiggly/dashed.
     */
    private float[][] rings = new float[0][];
    private volatile boolean bordersReady;
    private final android.graphics.Path borderPath = new android.graphics.Path();

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private Choreographer choreographer;
    private long animTimeNanos;
    private long pausedAtMs;
    private boolean attached;
    private boolean aggregatedVisible = true;
    /** Host activity is backgrounded — stop drawing entirely (battery/RAM). */
    private boolean hostPaused;
    private boolean renderingActive;
    private boolean tickerPosted;
    private long lastPinPulseMs;
    private ScaleGestureDetector scaleDetector;
    private boolean scaling;
    private float focusX;
    private float focusY;
    /** When set, the map ignores touch pan/zoom and only auto-moves. */
    private boolean touchLocked;
    private Context lastContext;
    private volatile boolean renderGlobeIdle = true;

    private RadialGradient cachedAtm;
    private float cachedAtmR = -1f;
    private float cachedAtmCx, cachedAtmCy;
    private final float[] pinVector = new float[3];
    /**
     * Unit-radius ring gradient: transparent core (the beacon dot sits there),
     * hazy band peaking at ~0.7R, soft fade back to nothing. Scaled per frame
     * with a matrix so the pulse allocates nothing.
     */
    private RadialGradient pinRing;
    private final android.graphics.Matrix ringMatrix = new android.graphics.Matrix();
    private static final int[] RING_COLORS = {
        0x00000000, 0x00000000, 0x30FFFFFF, 0x7AFFFFFF, 0x26FFFFFF, 0x00000000
    };
    private static final float[] RING_STOPS = {0f, 0.30f, 0.54f, 0.70f, 0.86f, 1f};
    private static final int[] ATM_COLORS = {0x10FFFFFF, 0x00000000};
    private static final float[] ATM_STOPS = {0.88f, 1f};
    private float matrixRotY = Float.NaN, matrixRotX = Float.NaN;
    private float m00, m02, m10, m11, m12, m20, m21, m22;

    /**
     * Cached static globe (body + borders) so idle/pin-pulse frames do NOT
     * re-project 50k–100k segments every vsync — that was the root of the
     * "15 Hz flimsy" feel on 60–144 Hz panels.
     */
    private Bitmap staticCache;
    private Canvas staticCacheCanvas;
    private boolean staticCacheValid;
    private float cacheRotY = Float.NaN, cacheRotX = Float.NaN, cacheZoom = Float.NaN;
    private int cacheW, cacheH;

    public GlobeView(Context context) {
        super(context);
        init(context);
    }

    public GlobeView(Context context, AttributeSet attrs) {
        super(context, attrs);
        init(context);
    }

    /** Locked map: touch pan/pinch is ignored; automatic fly-to still works. */
    public void setTouchLocked(boolean locked) {
        touchLocked = locked;
        if (locked) {
            dragging = false;
            scaling = false;
            velX = 0;
            velY = 0;
            mapVelLon = 0;
            mapVelLat = 0;
        }
    }

    public boolean isTouchLocked() {
        return touchLocked;
    }

    private float minZoom() {
        return use2dFallback ? MAP_MIN_ZOOM : MIN_ZOOM;
    }

    private float maxZoom() {
        return use2dFallback ? MAP_MAX_ZOOM : MAX_ZOOM;
    }

    /**
     * Base pixels-per-degree for the flat map. Using the <b>larger</b> of the
     * width and height fit makes the world cover the whole view at zoom 1.0,
     * so the land reaches the top and bottom of the screen — no dark bars.
     */
    private static float mapBaseScale(float w, float h) {
        return Math.max(w / 360f, h / 180f);
    }

    private void init(Context context) {
        setBackgroundColor(Color.TRANSPARENT);
        // Software cache of borders is faster than HW layer re-recording 100k lines.
        // Keep default layer; we blit a pre-rasterized bitmap when camera is still.
        setWillNotDraw(false);
        choreographer = Choreographer.getInstance();

        bodyPaint.setColor(BODY);
        bodyPaint.setStyle(Paint.Style.FILL);

        oceanPaint.setColor(MAP_OCEAN);
        oceanPaint.setStyle(Paint.Style.FILL);
        landPaint.setColor(MAP_LAND);
        landPaint.setStyle(Paint.Style.FILL);
        landPaint.setAntiAlias(true);
        gridPaint.setColor(MAP_GRID);
        gridPaint.setStyle(Paint.Style.STROKE);
        gridPaint.setStrokeWidth(1f);
        gridPaint.setAntiAlias(true);
        eqPaint.setColor(MAP_EQ);
        eqPaint.setStyle(Paint.Style.STROKE);
        eqPaint.setStrokeWidth(1.4f);
        eqPaint.setAntiAlias(true);
        mapBorderPaint.setColor(MAP_BORDER);
        mapBorderPaint.setStyle(Paint.Style.STROKE);
        mapBorderPaint.setStrokeWidth(1.8f);
        mapBorderPaint.setStrokeCap(Paint.Cap.ROUND);
        mapBorderPaint.setStrokeJoin(Paint.Join.ROUND);
        mapBorderPaint.setAntiAlias(true);

        rimPaint.setStyle(Paint.Style.STROKE);
        rimPaint.setStrokeWidth(1.2f);
        rimPaint.setColor(RIM);

        haloPaint.setStyle(Paint.Style.STROKE);
        haloPaint.setStrokeWidth(6f);
        haloPaint.setColor(HALO);

        borderPaint.setStyle(Paint.Style.STROKE);
        borderPaint.setStrokeWidth(3f);
        borderPaint.setColor(BORDER);
        borderPaint.setStrokeCap(Paint.Cap.BUTT);
        borderPaint.setStrokeJoin(Paint.Join.ROUND);
        borderPaint.setAntiAlias(true);
        borderPaint.setDither(true);

        pinPaint.setColor(BEACON);
        pinPaint.setStyle(Paint.Style.FILL);
        pinPaint.setAntiAlias(true);
        ringPaint.setStyle(Paint.Style.FILL);
        ringPaint.setAntiAlias(true);

        int textFlags = Paint.ANTI_ALIAS_FLAG
            | Paint.SUBPIXEL_TEXT_FLAG
            | Paint.LINEAR_TEXT_FLAG
            | Paint.FILTER_BITMAP_FLAG;
        labelPaint.setFlags(textFlags);
        labelPaint.setColor(0xFFF2F4F6);
        labelPaint.setTextSize(13f * density());
        labelPaint.setTextAlign(Paint.Align.LEFT);
        labelPaint.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        if (Build.VERSION.SDK_INT >= 21) {
            try {
                labelPaint.setElegantTextHeight(true);
            } catch (Exception ignored) {
            }
        }

        setClickable(true);
        setFocusable(true);
        // No hardware layer: it duplicates our staticCache into a second
        // full-screen GPU texture (~9-18 MB on flagship phones) just to blit
        // the same bitmap. Software blit is already cached, so the saving
        // is pure win for the <50 MB idle budget.
        setLayerType(LAYER_TYPE_NONE, null);
        // Cap rendering to ~50% device resolution. The full-res bitmap
        // (1080x2400x2 = 5.2 MB, 1440x3200x2 = 9.2 MB) is redrawn every
        // frame while idle; a 0.5x cache is 1/4 the memory and visually
        // indistinguishable for a dark globe + thin borders.
        // We keep full-res interactive frames only while dragging/panning.

        scaleDetector = new ScaleGestureDetector(context,
            new ScaleGestureDetector.SimpleOnScaleGestureListener() {
                @Override
                public boolean onScaleBegin(ScaleGestureDetector d) {
                    scaling = true;
                    panActive = false;
                    velX = 0;
                    velY = 0;
                    mapVelLon = 0;
                    mapVelLat = 0;
                    focusX = d.getFocusX();
                    focusY = d.getFocusY();
                    // Seed the pan anchor at the pinch focus so the first
                    // single-finger move after the pinch cannot jump.
                    lastX = focusX;
                    lastY = focusY;
                    lastMoveMs = SystemClock.uptimeMillis();
                    return true;
                }

                @Override
                public boolean onScale(ScaleGestureDetector d) {
                    float factor = d.getScaleFactor();
                    // Slightly dampen for control.
                    factor = 1f + (factor - 1f) * (use2dFallback ? 1.10f : 1.15f);
                    focusX = d.getFocusX();
                    focusY = d.getFocusY();
                    if (use2dFallback) {
                        // Zoom around the pinch point so the map does not lurch
                        // when it reaches the zoom ceiling.
                        applyScale2d(factor, focusX, focusY);
                    } else {
                        zoom = clamp(zoom * factor, minZoom(), maxZoom());
                    }
                    requestAnim();
                    return true;
                }

                @Override
                public void onScaleEnd(ScaleGestureDetector d) {
                    scaling = false;
                    mapVelLon = 0;
                    mapVelLat = 0;
                }
            });

        lastContext = context.getApplicationContext();
        if (FORCE_2D) {
            // 2D (light) variant: proper equirectangular vector map (land
            // light grey, ocean dark, light borders) with pan/zoom. It still
            // needs borders/centroids, but skips the 3D sphere cache.
            use2dFallback = true;
        }
        loadCentroidsAsync(context);
        loadBordersAsync(context);
        requestAnim();
    }

    private void reloadAfterBackground() {
        Context ctx = lastContext;
        if (ctx == null) return;
        if (!bordersReady || rings.length == 0) {
            loadBordersAsync(ctx);
        }
        if (centroids.isEmpty()) {
            loadCentroidsAsync(ctx);
        }
    }

    private void loadCentroidsAsync(final Context context) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final Map<String, float[]> loaded = new HashMap<>();
                try {
                    InputStream in = context.getAssets().open("globe/country_centroids.json");
                    BufferedReader br = new BufferedReader(new InputStreamReader(in));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                    br.close();
                    JSONObject root = new JSONObject(sb.toString());
                    Iterator<String> keys = root.keys();
                    while (keys.hasNext()) {
                        String code = keys.next();
                        Object val = root.get(code);
                        if (!(val instanceof JSONObject)) continue;
                        JSONObject o = (JSONObject) val;
                        float lat = (float) o.optDouble("lat", o.optDouble("latitude", 0));
                        float lon = (float) o.optDouble("lon", o.optDouble("lng", o.optDouble("longitude", 0)));
                        loaded.put(code.toUpperCase(Locale.US), new float[]{lat, lon});
                    }
                } catch (Exception ignored) {
                    loaded.put("US", new float[]{39f, -98f});
                    loaded.put("GB", new float[]{54f, -2f});
                    loaded.put("DE", new float[]{51f, 10f});
                    loaded.put("IN", new float[]{22f, 79f});
                    loaded.put("JP", new float[]{36f, 138f});
                    loaded.put("NL", new float[]{52.3f, 5.3f});
                }
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        centroids.clear();
                        centroids.putAll(loaded);
                    }
                });
            }
        }, "zn-globe-centroids").start();
    }

    /**
     * Load country borders. Prefers the pre-baked {@code globe/borders.bin}
     * (one read, a tight float loop, no JSON object churn) and falls back to
     * the legacy geojson path if the binary is missing or unreadable.
     */
    private void loadBordersAsync(final Context context) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    float[][] ready = readBordersBin(context);
                    if (ready == null) {
                        ready = readBordersGeoJson(context);
                    }
                    if (ready == null) return;
                    final float[][] finalRings = ready;
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            rings = finalRings;
                            bordersReady = true;
                            staticCacheValid = false;
                            mapCacheValid = false;
                            latLonRings = null;
                            latLonReady = false;
                            invalidate();
                        }
                    });
                } catch (Exception e) {
                    android.util.Log.e("GlobeView", "border load failed", e);
                }
            }
        }, "zn-globe-borders").start();
    }

    /**
     * Binary borders: magic "ZNBR", uint32 ring count, uint32 per-ring point
     * counts, then {@code float lat, float lon} pairs little-endian. Pre-baked
     * by tools/generate_borders_bin.py — identical content to the geojson,
     * ~0.8 MB instead of ~3 MB, zero JSON allocation.
     */
    private float[][] readBordersBin(Context context) {
        try {
            InputStream in = context.getAssets().open("globe/borders.bin");
            try {
                byte[] bytes = readAllBytes(in);
                if (bytes == null || bytes.length < 8) return null;
                java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(bytes);
                if (buf.get() != 'Z' || buf.get() != 'N'
                    || buf.get() != 'B' || buf.get() != 'R') {
                    android.util.Log.w("GlobeView", "borders.bin magic mismatch");
                    return null;
                }
                buf.order(java.nio.ByteOrder.LITTLE_ENDIAN);
                long start = buf.position();
                int ringCount = buf.getInt();
                if (ringCount <= 0 || ringCount > 10000) return null;
                int headerEnd = (int) start + 4 + ringCount * 4;
                if (headerEnd > bytes.length) return null;
                int[] counts = new int[ringCount];
                int totalPts = 0;
                for (int i = 0; i < ringCount; i++) {
                    counts[i] = buf.getInt();
                    if (counts[i] < 3 || counts[i] > 1_000_000) return null;
                    totalPts += counts[i];
                }
                long bodyEnd = (long) buf.position() + (long) totalPts * 8L;
                if (bodyEnd > bytes.length) return null;
                List<float[]> loaded = new ArrayList<>(ringCount);
                float[] v = new float[3];
                for (int i = 0; i < ringCount; i++) {
                    float[] ring = sphereRing(buf, counts[i], v);
                    if (ring != null) loaded.add(ring);
                }
                return loaded.toArray(new float[0][]);
            } finally {
                try {
                    in.close();
                } catch (Exception ignored) {
                }
            }
        } catch (Exception e) {
            android.util.Log.w("GlobeView", "borders.bin unavailable, using geojson", e);
            return null;
        }
    }

    /** Read every vertex of a ring as unit-sphere xyz, closing the loop. */
    private static float[] sphereRing(java.nio.ByteBuffer buf, int count, float[] v) {
        float[] pts = new float[count * 3 + 3];
        int n = 0;
        float firstX = 0f, firstY = 0f, firstZ = 0f;
        float prevX = 0f, prevY = 0f, prevZ = 0f;
        for (int i = 0; i < count; i++) {
            float lat = buf.getFloat();
            float lon = buf.getFloat();
            latLngToVec3WindowsInto(lat, lon, 1.002f, v);
            if (n > 0) {
                float dx = v[0] - prevX, dy = v[1] - prevY, dz = v[2] - prevZ;
                if (dx * dx + dy * dy + dz * dz < 1e-14f) continue;
            }
            pts[n * 3] = v[0];
            pts[n * 3 + 1] = v[1];
            pts[n * 3 + 2] = v[2];
            if (n == 0) {
                firstX = v[0];
                firstY = v[1];
                firstZ = v[2];
            }
            prevX = v[0];
            prevY = v[1];
            prevZ = v[2];
            n++;
        }
        if (n < 3) return null;
        float dx = firstX - prevX, dy = firstY - prevY, dz = firstZ - prevZ;
        if (dx * dx + dy * dy + dz * dz > 1e-14f) {
            pts[n * 3] = firstX;
            pts[n * 3 + 1] = firstY;
            pts[n * 3 + 2] = firstZ;
            n++;
        }
        if (n * 3 == pts.length) return pts;
        float[] tight = new float[n * 3];
        System.arraycopy(pts, 0, tight, 0, tight.length);
        return tight;
    }

    private static byte[] readAllBytes(InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(1024 * 1024);
        byte[] chunk = new byte[64 * 1024];
        int nRead;
        while ((nRead = in.read(chunk)) != -1) {
            out.write(chunk, 0, nRead);
        }
        return out.toByteArray();
    }

    /** Legacy geojson loader, kept as a fallback for a missing/corrupt binary. */
    private float[][] readBordersGeoJson(Context context) {
        try {
            InputStream in = context.getAssets().open("globe/countries_50m.geojson");
            BufferedReader br = new BufferedReader(new InputStreamReader(in), 128 * 1024);
            StringBuilder sb = new StringBuilder(3 * 1024 * 1024);
            char[] buf = new char[128 * 1024];
            int n;
            while ((n = br.read(buf)) >= 0) sb.append(buf, 0, n);
            br.close();

            JSONObject root = new JSONObject(sb.toString());
            sb.setLength(0);
            JSONArray features = root.optJSONArray("features");
            if (features == null) {
                return null;
            }

            List<float[]> loaded = new ArrayList<>(4000);
            for (int i = 0; i < features.length(); i++) {
                JSONObject feat = features.optJSONObject(i);
                if (feat == null) continue;
                JSONObject geom = feat.optJSONObject("geometry");
                if (geom == null) continue;
                String type = geom.optString("type", "");
                JSONArray coords = geom.optJSONArray("coordinates");
                if (coords == null) continue;
                if ("Polygon".equals(type)) {
                    float[] ring = ringToSphere(coords.optJSONArray(0));
                    if (ring != null) loaded.add(ring);
                } else if ("MultiPolygon".equals(type)) {
                    for (int p = 0; p < coords.length(); p++) {
                        JSONArray poly = coords.optJSONArray(p);
                        if (poly == null) continue;
                        float[] ring = ringToSphere(poly.optJSONArray(0));
                        if (ring != null) loaded.add(ring);
                    }
                }
            }

            float[][] ready = loaded.toArray(new float[0][]);
            features = null;
            root = null;
            return ready;
        } catch (Exception e) {
            android.util.Log.e("GlobeView", "border load failed", e);
            return null;
        }
    }

    /** Every vertex of an outer ring → unit-sphere xyz. Closes the loop. */
    private static float[] ringToSphere(JSONArray ring) {
        if (ring == null || ring.length() < 3) return null;
        int len = ring.length();
        float[] pts = new float[len * 3 + 3];
        int n = 0;
        float firstX = 0, firstY = 0, firstZ = 0;
        float prevX = 0, prevY = 0, prevZ = 0;
        float[] v = new float[3];
        for (int i = 0; i < len; i++) {
            JSONArray pt = ring.optJSONArray(i);
            if (pt == null || pt.length() < 2) continue;
            float lon = (float) pt.optDouble(0, 0);
            float lat = (float) pt.optDouble(1, 0);
            latLngToVec3WindowsInto(lat, lon, 1.002f, v);
            if (n > 0) {
                float dx = v[0] - prevX, dy = v[1] - prevY, dz = v[2] - prevZ;
                if (dx * dx + dy * dy + dz * dz < 1e-14f) continue;
            }
            pts[n * 3] = v[0];
            pts[n * 3 + 1] = v[1];
            pts[n * 3 + 2] = v[2];
            if (n == 0) {
                firstX = v[0];
                firstY = v[1];
                firstZ = v[2];
            }
            prevX = v[0];
            prevY = v[1];
            prevZ = v[2];
            n++;
        }
        if (n < 3) return null;
        float dx = firstX - prevX, dy = firstY - prevY, dz = firstZ - prevZ;
        if (dx * dx + dy * dy + dz * dz > 1e-14f) {
            pts[n * 3] = firstX;
            pts[n * 3 + 1] = firstY;
            pts[n * 3 + 2] = firstZ;
            n++;
        }
        if (n * 3 == pts.length) return pts;
        float[] tight = new float[n * 3];
        System.arraycopy(pts, 0, tight, 0, tight.length);
        return tight;
    }

    private static void latLngToVec3WindowsInto(float latDeg, float lonDeg, float radius, float[] out) {
        double phi = Math.toRadians(90.0 - latDeg);
        double theta = Math.toRadians(lonDeg + 180.0);
        double r = radius;
        out[0] = (float) (-r * Math.sin(phi) * Math.cos(theta));
        out[1] = (float) (r * Math.cos(phi));
        out[2] = (float) (r * Math.sin(phi) * Math.sin(theta));
    }

    /**
     * Exact port of apps/client/src/globe/mod.rs lat_lng_to_vec3.
     * This is the coordinate system the Windows globe uses — do not replace
     * with the classic ECEF formula or geography will not match.
     */
    private static float[] latLngToVec3Windows(float latDeg, float lonDeg, float radius) {
        float[] out = new float[3];
        latLngToVec3WindowsInto(latDeg, lonDeg, radius, out);
        return out;
    }

    /**
     * Pan to exact GeoIP coordinates (city-level, Windows parity).
     * Prefer this over {@link #panToCountry} whenever lat/lon are available.
     */
    public void panTo(float lat, float lon, String label) {
        panToPrecise(lat, lon, label, "", "", maxZoom());
    }

    /**
     * Full exit badge: city-precise pin + flag emoji + IPv4 on the globe.
     * Refresh always flies to the maximum zoom and lands exactly on the pin.
     */
    public void panToExit(
        float lat, float lon, String flagEmoji, String ipv4, String cityCountry
    ) {
        pinFlag = flagEmoji == null ? "" : flagEmoji;
        pinIp = ipv4 == null ? "" : ipv4;
        pinCity = cityCountry == null ? "" : cityCountry;
        String label = pinCity;
        if (label.length() == 0 && pinIp.length() > 0) label = pinIp;
        panToPrecise(lat, lon, label, pinFlag, pinIp, maxZoom());
    }

    public void panTo(float lat, float lon, String label, float focusZoom) {
        panToPrecise(lat, lon, label, pinFlag, pinIp, focusZoom);
    }

    private void panToPrecise(
        float lat, float lon, String label, String flag, String ip, float focusZoom
    ) {
        if (Float.isNaN(lat) || Float.isNaN(lon)) return;
        if (lat < -90f || lat > 90f || lon < -180f || lon > 180f) return;
        pinLat = lat;
        pinLon = lon;
        latLngToVec3WindowsInto(lat, lon, 1.01f, pinVector);
        pinLabel = label == null ? "" : label;
        if (flag != null) pinFlag = flag;
        if (ip != null) pinIp = ip;
        if (use2dFallback) {
            panStartY = mapCenterLon;
            panStartX = mapCenterLat;
            panStartZoom = zoom;
            panTargetY = lon;
            float dy = panTargetY - panStartY;
            while (dy > 180f) panTargetY -= 360f;
            while (dy < -180f) panTargetY += 360f;
            panTargetZoom = clamp(focusZoom, minZoom(), maxZoom());
            panTargetX = clampLat2dForZoom(lat, panTargetZoom);
            panStartMs = SystemClock.uptimeMillis();
            panActive = true;
            velX = 0;
            velY = 0;
            mapVelLon = 0;
            mapVelLat = 0;
            requestAnim();
            return;
        }
        float[] target = rotationsToCenter(lat, lon);
        panStartY = rotY;
        panStartX = rotX;
        panStartZoom = zoom;
        panTargetY = target[0];
        float dy = panTargetY - panStartY;
        while (dy > Math.PI) {
            panTargetY -= (float) (2 * Math.PI);
            dy = panTargetY - panStartY;
        }
        while (dy < -Math.PI) {
            panTargetY += (float) (2 * Math.PI);
            dy = panTargetY - panStartY;
        }
        panTargetX = clamp(target[1], -1.35f, 1.35f);
        panTargetZoom = clamp(focusZoom, minZoom(), maxZoom());
        panStartMs = SystemClock.uptimeMillis();
        panActive = true;
        velX = 0;
        velY = 0;
        requestAnim();
    }

    public void panToCountry(String iso2, String label) {
        panToCountry(iso2, label, maxZoom());
    }

    /** Country focus with an explicit zoom — every focus defaults to maximum zoom. */
    public void panToCountry(String iso2, String label, float focusZoom) {
        float zoom = Float.isNaN(focusZoom) ? maxZoom() : focusZoom;
        if (iso2 != null && iso2.length() == 2) {
            float[] c = centroids.get(iso2.toUpperCase(Locale.US));
            if (c != null) {
                panToPrecise(c[0], c[1], label != null ? label : iso2,
                    pinFlag, pinIp, zoom);
                return;
            }
        }
        panToPrecise(20f, 0f, label != null ? label : "", pinFlag, pinIp, zoom);
    }

    /** Update floating exit badge without re-panning (IP card refresh). */
    public void setExitBadge(String flagEmoji, String ipv4, String cityCountry) {
        pinFlag = flagEmoji == null ? "" : flagEmoji;
        pinIp = ipv4 == null ? "" : ipv4;
        pinCity = cityCountry == null ? "" : cityCountry;
        if (pinCity.length() > 0) pinLabel = pinCity;
        else if (pinIp.length() > 0) pinLabel = pinIp;
        invalidate();
    }

    /** Re-fly to the pin at maximum zoom — the refresh behaviour. */
    public void forcePanRefresh() {
        if (!Float.isNaN(pinLat)) {
            panToPrecise(pinLat, pinLon, pinLabel, pinFlag, pinIp, maxZoom());
        }
    }

    /** Windows rotations_to_center. */
    private static float[] rotationsToCenter(float lat, float lon) {
        float[] p = latLngToVec3Windows(lat, lon, 1f);
        float rotY = (float) Math.atan2(-p[0], p[2]);
        float cy = (float) Math.cos(rotY);
        float sy = (float) Math.sin(rotY);
        float py2 = p[1];
        float pz2 = -sy * p[0] + cy * p[2];
        float rotX = (float) Math.atan2(py2, Math.max(1e-6, pz2));
        return new float[]{rotY, clamp(rotX, -1.35f, 1.35f)};
    }

    private void requestAnim() {
        staticCacheValid = false;
        mapCacheValid = false;
        requestAnimContinue();
    }

    private final Choreographer.FrameCallback ticker = new Choreographer.FrameCallback() {
        @Override
        public void doFrame(long frameTimeNanos) {
            tickerPosted = false;
            if (!renderingActive) return;
            long now = frameTimeNanos / 1000000L;
            float dt = animTimeNanos == 0 ? 0f
                : Math.max(0f, Math.min(1f / 20f, (frameTimeNanos - animTimeNanos) / 1000000000f));
            animTimeNanos = frameTimeNanos;
            boolean cameraMoving = false;

            if (panActive) {
                float elapsed = (now - panStartMs) / 1000f;
                float duration = 0.68f;
                float t = clamp(elapsed / duration, 0f, 1f);
                float ease = easeInOutCubic(t);
                float zoomT = clamp((t - 0.06f) / 0.94f, 0f, 1f);
                float zoomEase = easeInOutCubic(zoomT);
                if (use2dFallback) {
                    mapCenterLon = panStartY + (panTargetY - panStartY) * ease;
                    mapCenterLat = panStartX + (panTargetX - panStartX) * ease;
                    zoom = panStartZoom + (panTargetZoom - panStartZoom) * zoomEase;
                    mapCenterLat = clampLat2d(mapCenterLat);
                    if (t >= 1f) {
                        mapCenterLon = panTargetY;
                        mapCenterLat = panTargetX;
                        zoom = panTargetZoom;
                        panActive = false;
                        mapCacheValid = false;
                    }
                } else {
                    rotY = panStartY + (panTargetY - panStartY) * ease;
                    rotX = panStartX + (panTargetX - panStartX) * ease;
                    zoom = panStartZoom + (panTargetZoom - panStartZoom) * zoomEase;
                    rotX = clamp(rotX, -1.35f, 1.35f);
                    if (t >= 1f) {
                        rotY = panTargetY;
                        rotX = panTargetX;
                        zoom = panTargetZoom;
                        panActive = false;
                        staticCacheValid = false;
                    }
                }
                cameraMoving = true;
            } else if (!dragging && !scaling) {
                if (use2dFallback) {
                    float decay = (float) Math.exp(-5.5 * dt);
                    if (Math.abs(mapVelLon) > 0.5f || Math.abs(mapVelLat) > 0.5f) {
                        mapCenterLon += mapVelLon * dt;
                        mapCenterLat = clampLat2d(mapCenterLat + mapVelLat * dt);
                        mapVelLon *= decay;
                        mapVelLat *= decay;
                        cameraMoving = true;
                    }
                } else if (Math.abs(velY) > 0.015f || Math.abs(velX) > 0.015f) {
                    rotY += velY * dt;
                    rotX = clamp(rotX + velX * dt, -1.35f, 1.35f);
                    float decay = (float) Math.exp(-5.5 * dt);
                    velY *= decay;
                    velX *= decay;
                    if (Math.abs(velY) < 0.015f) velY = 0;
                    if (Math.abs(velX) < 0.015f) velX = 0;
                    cameraMoving = true;
                }
            }

            if (cameraMoving) {
                staticCacheValid = false;
                mapCacheValid = false;
            }
            boolean drawing = cameraMoving || dragging || scaling;
            if (drawing) {
                lastPinPulseMs = now;
                invalidate();
            } else if (isPinVisible() && now - lastPinPulseMs >= 33) {
                lastPinPulseMs = now;
                invalidate();
            }
            updateRotationMatrix();
            if (drawing || isPinVisible()) {
                requestAnimContinue();
            } else {
                animTimeNanos = 0;
            }
        }
    };

    private void requestAnimContinue() {
        if (renderingActive && !tickerPosted) {
            tickerPosted = true;
            choreographer.postFrameCallback(ticker);
        }
    }

    /**
     * Host activity went to the background: halt all rendering immediately so
     * the globe costs nothing while not visible. Safe to call repeatedly.
     */
    public void pauseForBackground() {
        hostPaused = true;
        updateRenderingState();
    }

    /** Host activity is visible again: rendering resumes from the state flag. */
    public void resumeFromBackground() {
        hostPaused = false;
        updateRenderingState();
    }

    private void updateRenderingState() {
        boolean active = attached && aggregatedVisible && isShown()
            && getWindowVisibility() == VISIBLE && getWidth() > 0 && getHeight() > 0
            && !hostPaused;
        if (active == renderingActive) return;
        renderingActive = active;
        long now = SystemClock.uptimeMillis();
        animTimeNanos = 0;
        if (active) {
            if (panActive) panStartMs += now - Math.max(pausedAtMs, panStartMs);
            requestAnimContinue();
            renderGlobeIdle = true;
            reloadAfterBackground();
        } else {
            pausedAtMs = now;
            choreographer.removeFrameCallback(ticker);
            tickerPosted = false;
            if (dragging || scaling) {
                velX = 0;
                velY = 0;
            }
            dragging = false;
            scaling = false;
            // Release the 2-3 MB idle bitmap eagerly in the background
            // so onStop() drops RSS to native-only. Re-created lazily on
            // resume (ensureStaticCache checks null before reuse).
            if (staticCache != null) {
                staticCache.recycle();
                staticCache = null;
                staticCacheCanvas = null;
                staticCacheValid = false;
            }
            if (mapCache != null) {
                mapCache.recycle();
                mapCache = null;
                mapCacheCanvas = null;
                mapCacheValid = false;
            }
            // Drop border rings — reloading reads an 0.8 MB binary file;
            // keeping the float[][] in memory while backgrounded costs
            // several MB for zero visible benefit. They are re-parsed on
            // next foreground. This is the single easiest background win.
            rings = new float[0][];
            latLonRings = null;
            latLonReady = false;
            bordersReady = false;
            renderGlobeIdle = false;
        }
    }

    private void updateRotationMatrix() {
        if (matrixRotY == rotY && matrixRotX == rotX) return;
        matrixRotY = rotY;
        matrixRotX = rotX;
        float sy = (float) Math.sin(rotY);
        float cy = (float) Math.cos(rotY);
        float sx = (float) Math.sin(rotX);
        float cx = (float) Math.cos(rotX);
        m00 = cy;
        m02 = sy;
        m10 = sy * sx;
        m11 = cx;
        m12 = -cy * sx;
        m20 = -sy * cx;
        m21 = sx;
        m22 = cy * cx;
    }

    private boolean isPinVisible() {
        if (Float.isNaN(pinLat) || Float.isNaN(pinLon)) return false;
        if (use2dFallback) {
            int w = getWidth();
            int h = getHeight();
            if (w <= 0 || h <= 0) return false;
            float scale = mapBaseScale(w, h) * zoom;
            if (scale <= 0) return false;
            float dl = normLon(pinLon - mapCenterLon);
            float px = w * 0.5f + dl * scale;
            float py = h * 0.5f - (pinLat - mapCenterLat) * scale;
            return px >= -40 && px <= w + 40 && py >= -40 && py <= h + 40;
        }
        return pinVector[0] * m20 + pinVector[1] * m21 + pinVector[2] * m22 >= 0f;
    }

    private static final float CACHE_SCALE = 0.5f;

    private void ensureStaticCache(int w, int h) {
        int cacheWantedW = Math.max(1, Math.round(w * CACHE_SCALE));
        int cacheWantedH = Math.max(1, Math.round(h * CACHE_SCALE));
        boolean camChanged = Float.isNaN(cacheRotY)
            || Math.abs(cacheRotY - rotY) > 0.0002f
            || Math.abs(cacheRotX - rotX) > 0.0002f
            || Math.abs(cacheZoom - zoom) > 0.0005f
            || cacheW != cacheWantedW || cacheH != cacheWantedH;
        if (staticCacheValid && !camChanged && staticCache != null) return;

        if (staticCache == null || cacheW != cacheWantedW || cacheH != cacheWantedH) {
            if (staticCache != null) staticCache.recycle();
            // RGB_565 is fine for the dark globe on an opaque black frame —
            // half the bandwidth and RAM of ARGB_8888. The 0.5x scale cuts it
            // another 3/4: 1440x3200 frame = 2.3 MB cache instead of 9.2 MB.
            // We draw the cached bitmap scaled up in onDraw; borders are
            // drawn with round joins so upscaling stays crisp enough.
            staticCache = Bitmap.createBitmap(cacheWantedW, cacheWantedH, Bitmap.Config.ARGB_8888);
            staticCacheCanvas = new Canvas(staticCache);
            // Draw borders at cache resolution so projection matches blit.
            cacheW = cacheWantedW;
            cacheH = cacheWantedH;
        }
        staticCache.eraseColor(Color.TRANSPARENT);
        // Draw at cache scale: Canvas transform lets drawGlobeBodyAndBorders
        // keep using the full w/h math while targeting the smaller bitmap.
        float sx = cacheWantedW / (float) w;
        float sy = cacheWantedH / (float) h;
        staticCacheCanvas.save();
        staticCacheCanvas.scale(sx, sy);
        drawGlobeBodyAndBorders(staticCacheCanvas, w, h);
        staticCacheCanvas.restore();
        cacheRotY = rotY;
        cacheRotX = rotX;
        cacheZoom = zoom;
        staticCacheValid = true;
    }

    private volatile boolean use2dFallback;

    private void buildLatLonIfNeeded() {
        if (latLonReady && latLonRings != null) return;
        if (!bordersReady || rings.length == 0) return;
        float[][] out = new float[rings.length][];
        ringMinLat = new float[rings.length];
        ringMaxLat = new float[rings.length];
        ringAvgLon = new float[rings.length];
        ringLonSpan = new float[rings.length];
        for (int ri = 0; ri < rings.length; ri++) {
            float[] xyz = rings[ri];
            if (xyz == null) continue;
            int n = xyz.length / 3;
            float[] ll = new float[n * 2];
            float minLat = 90f, maxLat = -90f;
            for (int i = 0; i < n; i++) {
                double x = xyz[i * 3], y = xyz[i * 3 + 1], z = xyz[i * 3 + 2];
                double r = Math.sqrt(x * x + y * y + z * z);
                if (r < 1e-6) r = 1;
                double yn = Math.max(-1.0, Math.min(1.0, y / r));
                float lat = (float) Math.toDegrees(Math.asin(yn));
                double sp = Math.sqrt(x * x + z * z);
                float lon;
                if (sp < 1e-6) lon = -180f;
                else lon = (float) (Math.toDegrees(Math.atan2(z, -x)) - 180.0);
                ll[i * 2] = lat;
                ll[i * 2 + 1] = lon;
                if (lat < minLat) minLat = lat;
                if (lat > maxLat) maxLat = lat;
            }
            // Unwrapped average longitude + span for viewport culling.
            float run = ll[1];
            float minU = run, maxU = run;
            double sum = run;
            for (int i = 1; i < n; i++) {
                float d = ll[i * 2 + 1] - ll[(i - 1) * 2 + 1];
                while (d > 180f) d -= 360f;
                while (d < -180f) d += 360f;
                run += d;
                sum += run;
                if (run < minU) minU = run;
                if (run > maxU) maxU = run;
            }
            ringMinLat[ri] = minLat;
            ringMaxLat[ri] = maxLat;
            ringAvgLon[ri] = (float) (sum / Math.max(1, n));
            ringLonSpan[ri] = maxU - minU;
            out[ri] = ll;
        }
        latLonRings = out;
        latLonReady = true;
        mapCacheValid = false;
    }

    private void ensureMapCache(int w, int h) {
        int cw = Math.max(1, Math.round(w * MAP_CACHE_SCALE));
        int ch = Math.max(1, Math.round(h * MAP_CACHE_SCALE));
        boolean camChanged = Float.isNaN(cacheMapLon)
            || Math.abs(cacheMapLon - mapCenterLon) > 0.05f
            || Math.abs(cacheMapLat - mapCenterLat) > 0.05f
            || Math.abs(cacheMapZoom - zoom) > 0.002f
            || mapCacheW != cw || mapCacheH != ch;
        if (mapCacheValid && !camChanged && mapCache != null) return;
        if (mapCache == null || mapCacheW != cw || mapCacheH != ch) {
            if (mapCache != null) mapCache.recycle();
            mapCache = Bitmap.createBitmap(cw, ch, Bitmap.Config.ARGB_8888);
            mapCacheCanvas = new Canvas(mapCache);
            mapCacheW = cw;
            mapCacheH = ch;
        }
        mapCache.eraseColor(Color.TRANSPARENT);
        float sx = cw / (float) w;
        float sy = ch / (float) h;
        mapCacheCanvas.save();
        mapCacheCanvas.scale(sx, sy);
        draw2dMap(mapCacheCanvas, w, h);
        mapCacheCanvas.restore();
        cacheMapLon = mapCenterLon;
        cacheMapLat = mapCenterLat;
        cacheMapZoom = zoom;
        mapCacheValid = true;
    }

    private void draw2dMap(Canvas canvas, int w, int h) {
        canvas.drawColor(MAP_OCEAN);
        float cx = w * 0.5f;
        float cy = h * 0.5f;
        float scale = mapBaseScale(w, h) * zoom;
        if (scale <= 0) return;
        float lonHalf = 180f / zoom;
        float latHalf = (h * 0.5f) / scale;
        mapBorderPaint.setStrokeWidth(clamp(1.5f + zoom * 0.28f, 1.8f, 3.2f));
        // No graticule: the flat map is land + borders + pin only, so it reads
        // like a real map instead of graph paper.
        buildLatLonIfNeeded();
        if (latLonRings == null) return;
        for (int ri = 0; ri < latLonRings.length; ri++) {
            float[] ll = latLonRings[ri];
            if (ll == null) continue;
            int n = ll.length / 2;
            if (n < 2) continue;
            // Viewport culling: skip rings entirely off-screen.
            if (ringMaxLat != null) {
                if (ringMaxLat[ri] < mapCenterLat - latHalf - 6f
                    || ringMinLat[ri] > mapCenterLat + latHalf + 6f) {
                    continue;
                }
            }
            if (unwScratch.length < n) unwScratch = new float[n];
            float[] unw = unwScratch;
            unw[0] = ll[1];
            for (int i = 1; i < n; i++) {
                float d = ll[i * 2 + 1] - ll[(i - 1) * 2 + 1];
                while (d > 180f) d -= 360f;
                while (d < -180f) d += 360f;
                unw[i] = unw[i - 1] + d;
            }
            float avg = ringAvgLon != null ? ringAvgLon[ri] : unw[0];
            float span = ringLonSpan != null ? ringLonSpan[ri] : 0f;
            float k = Math.round((mapCenterLon - avg) / 360f);
            float ringCenter = avg + k * 360f;
            if (Math.abs(ringCenter - mapCenterLon) > lonHalf + span * 0.5f + 6f) {
                continue;
            }
            mapPath.rewind();
            boolean started = false;
            for (int i = 0; i < n; i++) {
                float lonS = unw[i] + k * 360f;
                float x = cx + (lonS - mapCenterLon) * scale;
                float y = cy - (ll[i * 2] - mapCenterLat) * scale;
                if (i == 0) {
                    mapPath.moveTo(x, y);
                    started = true;
                } else {
                    mapPath.lineTo(x, y);
                }
            }
            if (started) {
                mapPath.close();
                canvas.drawPath(mapPath, landPaint);
                canvas.drawPath(mapPath, mapBorderPaint);
            }
        }
    }

    private static float normLon(float d) {
        while (d > 180f) d -= 360f;
        while (d < -180f) d += 360f;
        return d;
    }

    private void draw2dFallback(Canvas canvas, int w, int h) {
        buildLatLonIfNeeded();
        boolean interactive = dragging || scaling || panActive
            || Math.abs(mapVelLon) > 0.5f || Math.abs(mapVelLat) > 0.5f;
        if (interactive) {
            draw2dMap(canvas, w, h);
        } else {
            ensureMapCache(w, h);
            if (mapCache != null) {
                float dx = w / (float) mapCache.getWidth();
                float dy = h / (float) mapCache.getHeight();
                canvas.save();
                canvas.scale(dx, dy);
                canvas.drawBitmap(mapCache, 0, 0, null);
                canvas.restore();
            } else {
                draw2dMap(canvas, w, h);
            }
        }
        float cx = w * 0.5f;
        float cy = h * 0.5f;
        float scale = mapBaseScale(w, h) * zoom;
        drawPin2d(canvas, w, cx, cy, scale);
    }

    private void drawPin2d(Canvas canvas, int w, float cx, float cy, float scale) {
        if (Float.isNaN(pinLat) || Float.isNaN(pinLon)) { pinScreenX = Float.NaN; pinScreenY = Float.NaN; return; }
        float dl = normLon(pinLon - mapCenterLon);
        float px = cx + dl * scale;
        float py = cy - (pinLat - mapCenterLat) * scale;
        if (px < -40 || px > w + 40 || py < -40 || getHeight() + 40 < py) return;
        float d = density();
        long now = SystemClock.uptimeMillis();
        float breath = 0.5f + 0.5f * (float) Math.sin(now / 1000.0 * 1.7);
        float core = (3.6f + breath * 2.0f) * d;
        pinScreenX = px;
        pinScreenY = py;
        pinTapRadiusPx = Math.max(24f * d, core * 3f);
        pinPaint.setColor(pinColor);
        canvas.drawCircle(px, py, core, pinPaint);
        boolean right = px < w * 0.62f;
        float textX = right ? px + 9f * d : px - 9f * d;
        labelPaint.setTextAlign(right ? Paint.Align.LEFT : Paint.Align.RIGHT);
        float lineY = py - 2.2f * d;
        if (pinFlag.length() > 0) {
            labelPaint.setTextSize(12.5f * d);
            labelPaint.setColor(0xFFFFFFFF);
            canvas.drawText(pinFlag, textX, lineY, labelPaint);
            lineY += 13f * d;
        }
        if (pinIp.length() > 0) {
            labelPaint.setTextSize(10.5f * d);
            labelPaint.setColor(0xFFE8EAED);
            canvas.drawText(pinIp, textX, lineY, labelPaint);
            lineY += 12f * d;
        }
        if (pinCity.length() > 0) {
            labelPaint.setTextSize(9f * d);
            labelPaint.setColor(0xB8E8E8E8);
            canvas.drawText(pinCity, textX, lineY, labelPaint);
        }
        labelPaint.setTextAlign(Paint.Align.LEFT);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;
        if (use2dFallback) {
            draw2dFallback(canvas, w, h);
            return;
        }
        updateRotationMatrix();

        boolean interactive = dragging || scaling || panActive
            || Math.abs(velY) > 0.015f || Math.abs(velX) > 0.015f;

        if (interactive) {
            drawGlobeBodyAndBorders(canvas, w, h);
        } else {
            ensureStaticCache(w, h);
            if (staticCache != null) {
                // Upscale the 0.5x cache to fill the view. Sampling is
                // billinear (FILTER_BITMAP default) and borders are drawn
                // with round joins/ stroke 3px*scale, so this stays sharp
                // while keeping the idle RSS at ~2-3 MB instead of ~9 MB.
                float dx = w / (float) staticCache.getWidth();
                float dy = h / (float) staticCache.getHeight();
                canvas.save();
                canvas.scale(dx, dy);
                canvas.drawBitmap(staticCache, 0, 0, null);
                canvas.restore();
            } else {
                drawGlobeBodyAndBorders(canvas, w, h);
            }
        }

        // Pin / badge always drawn on top (cheap)
        float cx = w * 0.5f;
        float cy = h * 0.5f + h * GLOBE_CENTER_Y_OFFSET;
        float r = Math.min(w, h) * 0.42f * zoom;
        drawPinAndBadge(canvas, w, cx, cy, r);
    }

    /** Switch to the light 2D vector map (low memory or the 2D variant). */
    public void setUse2dFallback(boolean use) {
        if (use2dFallback == use) return;
        use2dFallback = use;
        if (use) {
            if (staticCache != null) {
                staticCache.recycle();
                staticCache = null;
                staticCacheCanvas = null;
            }
            // Keep borders (2D needs them) — only the 3D cache is dropped.
            mapCacheValid = false;
            staticCacheValid = false;
            renderingActive = false;
            choreographer.removeFrameCallback(ticker);
            tickerPosted = false;
            requestAnimContinue();
        } else {
            if (mapCache != null) {
                mapCache.recycle();
                mapCache = null;
                mapCacheCanvas = null;
                mapCacheValid = false;
            }
            reloadAfterBackground();
        }
        invalidate();
    }

    private void drawGlobeBodyAndBorders(Canvas canvas, int w, int h) {
        float cx = w * 0.5f;
        float cy = h * 0.5f + h * GLOBE_CENTER_Y_OFFSET;
        float r = Math.min(w, h) * 0.42f * zoom;

        if (cachedAtm == null || Math.abs(cachedAtmR - r) > 1.5f
            || Math.abs(cachedAtmCx - cx) > 0.5f || Math.abs(cachedAtmCy - cy) > 0.5f) {
            cachedAtmR = r;
            cachedAtmCx = cx;
            cachedAtmCy = cy;
            cachedAtm = new RadialGradient(
                cx, cy, r * 1.12f,
                ATM_COLORS,
                ATM_STOPS,
                Shader.TileMode.CLAMP
            );
        }
        atmPaint.setShader(cachedAtm);
        canvas.drawCircle(cx, cy, r * 1.06f, atmPaint);
        atmPaint.setShader(null);

        canvas.drawCircle(cx, cy, r, bodyPaint);
        canvas.drawCircle(cx, cy, r + 3f, haloPaint);
        canvas.drawCircle(cx, cy, r, rimPaint);

        if (!bordersReady || rings.length == 0) return;

        borderPath.rewind();
        for (int ri = 0; ri < rings.length; ri++) {
            float[] pts = rings[ri];
            if (pts == null) continue;
            int n = pts.length / 3;
            if (n < 2) continue;
            boolean started = false;
            boolean prevFront = false;
            for (int i = 0; i < n; i++) {
                int o = i * 3;
                float px = pts[o], py = pts[o + 1], pz = pts[o + 2];
                float zt = px * m20 + py * m21 + pz * m22;
                boolean front = zt >= -0.02f;
                if (!front) {
                    started = false;
                    prevFront = false;
                    continue;
                }
                float xt = px * m00 + pz * m02;
                float yt = px * m10 + py * m11 + pz * m12;
                float sx2 = cx + xt * r;
                float sy2 = cy + (-yt) * r;
                if (!started || !prevFront) {
                    borderPath.moveTo(sx2, sy2);
                    started = true;
                } else {
                    borderPath.lineTo(sx2, sy2);
                }
                prevFront = true;
            }
        }
        canvas.drawPath(borderPath, borderPaint);
    }

    private void drawPinAndBadge(Canvas canvas, int w, float cx, float cy, float r) {
        if (!isPinVisible()) { pinScreenX = Float.NaN; pinScreenY = Float.NaN; return; }
        float[] p = pinVector;
        float yt = p[0] * m10 + p[1] * m11 + p[2] * m12;
        float xt = p[0] * m00 + p[2] * m02;
        float px = cx + xt * r;
        float py = cy + (-yt) * r;
        float d = density();

        long now = SystemClock.uptimeMillis();
        // The location dot itself breathes: one clean circle whose radius
        // smoothly grows and shrinks (about ±28%), with only a faint static
        // halo for contrast. No expanding rings or radar-style sweeps.
        float breath = 0.5f + 0.5f * (float) Math.sin(now / 1000.0 * 1.7);
        float core = (3.6f + breath * 2.0f) * d;
        pinScreenX = px;
        pinScreenY = py;
        pinTapRadiusPx = Math.max(24f * d, core * 3f);
        pinPaint.setColor(pinColor);
        canvas.drawCircle(px, py, core, pinPaint);

        // Compact exit chip: flag + IP sit beside the glowing dot — not a HUD.
        boolean right = px < w * 0.62f;
        float textX = right ? px + 9f * d : px - 9f * d;
        labelPaint.setTextAlign(right ? Paint.Align.LEFT : Paint.Align.RIGHT);

        float lineY = py - 2.2f * d;
        if (pinFlag.length() > 0) {
            labelPaint.setTextSize(12.5f * d);
            labelPaint.setColor(0xFFFFFFFF);
            canvas.drawText(pinFlag, textX, lineY, labelPaint);
            lineY += 13f * d;
        }
        if (pinIp.length() > 0) {
            labelPaint.setTextSize(10.5f * d);
            labelPaint.setColor(0xFFE8EAED);
            canvas.drawText(pinIp, textX, lineY, labelPaint);
            lineY += 12f * d;
        }
        if (pinCity.length() > 0) {
            labelPaint.setTextSize(9f * d);
            labelPaint.setColor(0xB8E8E8E8);
            canvas.drawText(pinCity, textX, lineY, labelPaint);
        }
        labelPaint.setTextAlign(Paint.Align.LEFT);
    }

    private float density() {
        return getResources().getDisplayMetrics().density;
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        attached = true;
        aggregatedVisible = isShown();
        updateRenderingState();
    }

    @Override
    protected void onWindowVisibilityChanged(int visibility) {
        super.onWindowVisibilityChanged(visibility);
        updateRenderingState();
    }

    @Override
    protected void onVisibilityChanged(View changedView, int visibility) {
        super.onVisibilityChanged(changedView, visibility);
        updateRenderingState();
    }

    @Override
    public void onVisibilityAggregated(boolean isVisible) {
        super.onVisibilityAggregated(isVisible);
        aggregatedVisible = isVisible;
        updateRenderingState();
    }

    private boolean isPinTap(float x, float y) {
        if (Float.isNaN(pinScreenX) || Float.isNaN(pinScreenY)) return false;
        float dx = x - pinScreenX;
        float dy = y - pinScreenY;
        float r = Math.max(pinTapRadiusPx, 24f * density());
        return dx * dx + dy * dy <= r * r;
    }

    private boolean isTapGesture(MotionEvent event) {
        if (SystemClock.uptimeMillis() - tapDownMs > 600L) return false;
        float dx = event.getX() - tapDownX;
        float dy = event.getY() - tapDownY;
        float slop = 18f * density();
        return dx * dx + dy * dy <= slop * slop;
    }

    private void notifyMapTap(float x, float y) {
        if (pinTapListener == null) return;
        if (isPinTap(x, y)) pinTapListener.onPinTap();
        else pinTapListener.onGlobeTap();
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        int masked = event.getActionMasked();
        if (masked == MotionEvent.ACTION_DOWN) {
            tapDownX = event.getX();
            tapDownY = event.getY();
            tapDownMs = SystemClock.uptimeMillis();
        }
        // Locked map: ignore pan/zoom gestures so the page can still scroll,
        // but a tap directly on the pin still opens its details popover.
        if (touchLocked) {
            if (masked == MotionEvent.ACTION_DOWN) {
                return isPinTap(event.getX(), event.getY());
            }
            if (masked == MotionEvent.ACTION_UP) {
                if (isTapGesture(event)) notifyMapTap(event.getX(), event.getY());
                return true;
            }
            return false;
        }
        boolean scaleHandled = scaleDetector.onTouchEvent(event);
        if (event.getActionMasked() == MotionEvent.ACTION_POINTER_UP) {
            // A finger left the pinch. Re-anchor on the remaining finger and
            // drop fling velocity so the map cannot jump when the single-
            // finger drag resumes.
            int up = event.getActionIndex();
            int keep = up == 0 ? 1 : 0;
            if (keep < event.getPointerCount()) {
                lastX = event.getX(keep);
                lastY = event.getY(keep);
            }
            lastMoveMs = SystemClock.uptimeMillis();
            velX = 0;
            velY = 0;
            mapVelLon = 0;
            mapVelLat = 0;
            return true;
        }
        if (scaling || event.getPointerCount() > 1) {
            getParent().requestDisallowInterceptTouchEvent(true);
            return true;
        }
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                dragging = true;
                panActive = false;
                velX = 0;
                velY = 0;
                mapVelLon = 0;
                mapVelLat = 0;
                lastX = event.getX();
                lastY = event.getY();
                lastMoveMs = SystemClock.uptimeMillis();
                if (use2dFallback) {
                    long nowMs = lastMoveMs;
                    float tdx = event.getX() - lastTapX;
                    float tdy = event.getY() - lastTapY;
                    if (nowMs - lastTapMs < 320
                        && tdx * tdx + tdy * tdy < dpTapSlop()) {
                        doubleTapZoom2d(event.getX(), event.getY());
                        lastTapMs = 0;
                    } else {
                        lastTapMs = nowMs;
                        lastTapX = event.getX();
                        lastTapY = event.getY();
                    }
                }
                getParent().requestDisallowInterceptTouchEvent(true);
                return true;
            case MotionEvent.ACTION_POINTER_UP: {
                // Handled above (before the multi-pointer early return). This
                // case is kept unreachable-safe for older dispatchers.
                int up = event.getActionIndex();
                int keep = up == 0 ? 1 : 0;
                if (keep < event.getPointerCount()) {
                    lastX = event.getX(keep);
                    lastY = event.getY(keep);
                }
                velX = 0;
                velY = 0;
                mapVelLon = 0;
                mapVelLat = 0;
                return true;
            }
            case MotionEvent.ACTION_MOVE: {
                float dx = event.getX() - lastX;
                float dy = event.getY() - lastY;
                long now = SystemClock.uptimeMillis();
                float dt = Math.max(1f / 240f, (now - lastMoveMs) / 1000f);
                lastMoveMs = now;
                if (use2dFallback) {
                    float scale = mapBaseScale(getWidth(), getHeight()) * Math.max(minZoom(), zoom);
                    if (scale <= 0) scale = 1f;
                    // Google-Maps drag: content follows the finger on both
                    // axes (finger up moves the content up, finger down down).
                    float mlon = -dx / scale;
                    float mlat = dy / scale;
                    mapCenterLon = normLon(mapCenterLon + mlon);
                    mapCenterLat = clampLat2d(mapCenterLat + mlat);
                    float instLon = mlon / dt;
                    float instLat = mlat / dt;
                    final float BLEND2 = 0.35f;
                    mapVelLon = mapVelLon * (1f - BLEND2) + instLon * BLEND2;
                    mapVelLat = mapVelLat * (1f - BLEND2) + instLat * BLEND2;
                    mapVelLon = clamp(mapVelLon, -180f, 180f);
                    mapVelLat = clamp(mapVelLat, -90f, 90f);
                } else {
                    // Zoom-scaled orbit: closer = slower, farther = faster.
                    float drag = ORBIT_DRAG / Math.max(0.85f, zoom);
                    float rdx = dx * drag;
                    float rdy = dy * drag;
                    rotY += rdx;
                    rotX = clamp(rotX + rdy, -1.35f, 1.35f);
                    float instVx = rdx / dt;
                    float instVy = rdy / dt;
                    final float BLEND = 0.35f;
                    velY = velY * (1f - BLEND) + instVx * BLEND;
                    velX = velX * (1f - BLEND) + instVy * BLEND;
                    velY = clamp(velY, -8f, 8f);
                    velX = clamp(velX, -8f, 8f);
                }
                lastX = event.getX();
                lastY = event.getY();
                requestAnim();
                return true;
            }
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                if (event.getActionMasked() == MotionEvent.ACTION_UP
                    && !scaling && event.getPointerCount() == 1
                    && isTapGesture(event)) {
                    notifyMapTap(event.getX(), event.getY());
                }
                dragging = false;
                getParent().requestDisallowInterceptTouchEvent(false);
                requestAnim();
                return true;
        }
        return scaleHandled || super.onTouchEvent(event);
    }

    /**
     * Vertical pan limit for the flat map: when zoomed out far enough that
     * the whole world fits, pin the centre to the equator; otherwise keep the
     * world edges from being dragged into empty space.
     */
    private float clampLat2d(float lat) {
        return clampLat2dForZoom(lat, zoom);
    }

    private float clampLat2dForZoom(float lat, float z) {
        int h = getHeight();
        int w = getWidth();
        if (h <= 0 || w <= 0) return clamp(lat, -80f, 80f);
        float scale = mapBaseScale(w, h) * Math.max(minZoom(), z);
        if (scale <= 0) return clamp(lat, -80f, 80f);
        float latHalf = (h * 0.5f) / scale;
        float maxCenter = Math.max(0f, 90f - latHalf);
        if (maxCenter <= 0f) return 0f;
        return clamp(lat, -maxCenter, maxCenter);
    }

    /** Zoom around the pinch point so the map does not lurch at the limit. */
    private void applyScale2d(float factor, float fx, float fy) {
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;
        float oldZoom = zoom;
        float newZoom = clamp(oldZoom * factor, minZoom(), maxZoom());
        if (Math.abs(newZoom - oldZoom) < 0.0001f) return;
        float oldScale = mapBaseScale(w, h) * Math.max(minZoom(), oldZoom);
        float newScale = mapBaseScale(w, h) * Math.max(minZoom(), newZoom);
        if (oldScale <= 0f || newScale <= 0f) return;
        float focusLon = mapCenterLon + (fx - w * 0.5f) / oldScale;
        float focusLat = mapCenterLat - (fy - h * 0.5f) / oldScale;
        mapCenterLon = normLon(focusLon - (fx - w * 0.5f) / newScale);
        zoom = newZoom;
        mapCenterLat = clampLat2d(focusLat + (fy - h * 0.5f) / newScale);
    }

    private float dpTapSlop() {
        float d = density();
        return (48f * d) * (48f * d);
    }

    /** Double-tap zooms in around the tapped point (Google-Maps style). */
    private void doubleTapZoom2d(float fx, float fy) {
        float w = getWidth();
        float h = getHeight();
        if (w <= 0 || h <= 0) return;
        float scale = mapBaseScale(w, h) * Math.max(minZoom(), zoom);
        if (scale <= 0) return;
        float tapLon = mapCenterLon + (fx - w * 0.5f) / scale;
        float tapLat = mapCenterLat - (fy - h * 0.5f) / scale;
        float newZoom = clamp(zoom * 1.7f, minZoom(), maxZoom());
        float newScale = mapBaseScale(w, h) * newZoom;
        panStartY = mapCenterLon;
        panStartX = mapCenterLat;
        panStartZoom = zoom;
        panTargetY = tapLon - (fx - w * 0.5f) / newScale;
        float latHalf = (h * 0.5f) / newScale;
        float maxCenter = Math.max(0f, 90f - latHalf);
        float targetLat = tapLat + (fy - h * 0.5f) / newScale;
        panTargetX = maxCenter <= 0f ? 0f : clamp(targetLat, -maxCenter, maxCenter);
        panTargetZoom = newZoom;
        panStartMs = SystemClock.uptimeMillis();
        panActive = true;
        mapVelLon = 0;
        mapVelLat = 0;
        requestAnim();
    }

    private static float easeInOutCubic(float t) {
        if (t < 0.5f) return 4f * t * t * t;
        double u = -2f * t + 2f;
        return 1f - (float) (u * u * u) / 2f;
    }

    private static float clamp(float v, float lo, float hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    @Override
    protected void onDetachedFromWindow() {
        attached = false;
        updateRenderingState();
        super.onDetachedFromWindow();
        if (staticCache != null) {
            staticCache.recycle();
            staticCache = null;
            staticCacheCanvas = null;
            staticCacheValid = false;
        }
        if (mapCache != null) {
            mapCache.recycle();
            mapCache = null;
            mapCacheCanvas = null;
            mapCacheValid = false;
        }
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        staticCacheValid = false;
        mapCacheValid = false;
        updateRenderingState();
        requestAnimContinue();
    }
}
