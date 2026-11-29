package io.zeronode.vpn;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.MotionEvent;
import android.view.View;
import android.widget.ScrollView;

/**
 * ScrollView with a real, correctly-mapped vertical scrollbar.
 *
 * <p>Geometry comes straight from the ScrollView metrics
 * ({@link #computeVerticalScrollRange()}, {@code ...Extent()},
 * {@code ...Offset()}), so the thumb length is exactly the visible fraction
 * and its position is exactly the scroll fraction — the same mapping a web
 * page uses. The track is drawn full-height; the thumb is proportional (with a
 * sensible minimum so it stays grabbable), draggable 1:1, and tapping the
 * track jumps the thumb under the finger.</p>
 *
 * <p>Full-screen pages call {@link #setBarEnabled(boolean) setBarEnabled(false)}
 * so the bar only appears inside genuine scrollable components (dropdowns,
 * profile lists, Tor country list).</p>
 */
final class SleekScrollView extends ScrollView {
    /** Keep the thumb touchable even for very long lists (200+ rows). */
    private static final float MIN_THUMB_DP = 30f;
    /** Visual width of track/thumb. Small, but crisp and clearly visible. */
    private static final float BAR_WIDTH_DP = 5f;
    private static final float TRACK_INSET_DP = 3f;

    private final Paint thumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean barEnabled = true;
    private boolean draggingThumb;
    private float dragGrab;

    SleekScrollView(Context context) {
        super(context);
        setVerticalScrollBarEnabled(false);
        setHorizontalScrollBarEnabled(false);
        setScrollbarFadingEnabled(false);
        setOverScrollMode(View.OVER_SCROLL_NEVER);
        // Bright, readable thumb; faint but visible full-height track.
        thumbPaint.setColor(0xF2FFFFFF);
        trackPaint.setColor(0x3DFFFFFF);
    }

    /** Full screens turn the bar off; inner scrollable components leave it on. */
    void setBarEnabled(boolean enabled) {
        if (this.barEnabled == enabled) return;
        this.barEnabled = enabled;
        invalidate();
    }

    boolean isBarEnabled() {
        return barEnabled;
    }

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    /**
     * Resolve scroll geometry from the child's real height when possible —
     * more reliable than the framework's reported range in popups, and it
     * guarantees the thumb maps to the actual visible fraction.
     *
     * @return {@code {range, extent, offset}}
     */
    private int[] scrollGeometry() {
        View child = getChildAt(0);
        int visible = getHeight() - getPaddingTop() - getPaddingBottom();
        int extent = visible > 0 ? visible : computeVerticalScrollExtent();
        int range = child != null && child.getHeight() > 0
            ? child.getHeight() : computeVerticalScrollRange();
        int offset = getScrollY();
        if (range <= extent) {
            offset = computeVerticalScrollOffset();
            if (range <= 0) range = computeVerticalScrollRange();
        }
        return new int[]{range, extent, offset};
    }

    /**
     * @return {@code {trackTop, trackLength, thumbTop, thumbLength}} in view
     *         coordinates, or {@code null} when everything fits (no bar).
     */
    private float[] thumbMetrics() {
        if (!barEnabled || getHeight() <= 0) return null;
        int[] geo = scrollGeometry();
        int range = geo[0];
        int extent = geo[1];
        int offset = geo[2];
        if (extent <= 0 || range <= extent) return null;

        float inset = dp(TRACK_INSET_DP);
        float trackTop = inset;
        float trackLen = getHeight() - inset * 2f;
        if (trackLen < dp(MIN_THUMB_DP)) {
            trackTop = 0f;
            trackLen = getHeight();
        }
        float len = trackLen * (extent / (float) range);
        float minLen = dp(MIN_THUMB_DP);
        if (len < minLen) len = minLen;
        if (len > trackLen) len = trackLen;

        int maxOffset = range - extent;
        float t = maxOffset <= 0 ? 0f : offset / (float) maxOffset;
        if (t < 0f) t = 0f;
        if (t > 1f) t = 1f;
        float top = trackTop + (trackLen - len) * t;
        return new float[]{trackTop, trackLen, top, len};
    }

    private boolean inBar(MotionEvent ev) {
        // Generous grab zone on the right edge. Inner lists keep right padding
        // so buttons/ticks never sit under it.
        return ev.getX() >= getWidth() - dp(20);
    }

    @Override
    protected void onScrollChanged(int l, int t, int oldl, int oldt) {
        super.onScrollChanged(l, t, oldl, oldt);
        if (barEnabled) invalidate();
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        invalidate();
    }

    @Override
    protected void onLayout(boolean changed, int l, int t, int r, int b) {
        super.onLayout(changed, l, t, r, b);
        // Content height changes re-map the thumb immediately.
        if (barEnabled) invalidate();
    }

    @Override
    protected void dispatchDraw(Canvas canvas) {
        super.dispatchDraw(canvas);
        float[] m = thumbMetrics();
        if (m == null) return;
        float width = dp(BAR_WIDTH_DP);
        float right = getWidth() - dp(2.5f);
        float left = right - width;
        float radius = width / 2f;
        // Full-height track so the user can always see where they are.
        canvas.drawRoundRect(left, m[0], right, m[0] + m[1], radius, radius, trackPaint);
        // Proportional, bright thumb at the exact scroll position.
        canvas.drawRoundRect(left, m[2], right, m[2] + m[3], radius, radius, thumbPaint);
    }

    private void scrollToThumbTop(float thumbTop, float[] m) {
        int[] geo = scrollGeometry();
        int range = geo[0];
        int extent = geo[1];
        int maxOffset = range - extent;
        float travel = m[1] - m[3];
        if (travel <= 0f || maxOffset <= 0) return;
        float t = (thumbTop - m[0]) / travel;
        if (t < 0f) t = 0f;
        if (t > 1f) t = 1f;
        scrollTo(getScrollX(), Math.round(t * maxOffset));
    }

    @Override
    public boolean onInterceptTouchEvent(MotionEvent ev) {
        if (barEnabled && ev.getActionMasked() == MotionEvent.ACTION_DOWN && inBar(ev)) {
            float[] m = thumbMetrics();
            if (m != null) {
                float y = ev.getY();
                if (y >= m[2] && y <= m[2] + m[3]) {
                    dragGrab = y - m[2];
                } else {
                    dragGrab = m[3] / 2f;
                    scrollToThumbTop(y - dragGrab, m);
                }
                draggingThumb = true;
                if (getParent() != null) {
                    getParent().requestDisallowInterceptTouchEvent(true);
                }
                return true;
            }
        }
        return super.onInterceptTouchEvent(ev);
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        if (draggingThumb) {
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_MOVE: {
                    float[] m = thumbMetrics();
                    if (m != null) scrollToThumbTop(ev.getY() - dragGrab, m);
                    return true;
                }
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    draggingThumb = false;
                    if (getParent() != null) {
                        getParent().requestDisallowInterceptTouchEvent(false);
                    }
                    return true;
                default:
                    return true;
            }
        }
        return super.onTouchEvent(ev);
    }
}