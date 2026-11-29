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
 * <p>Geometry comes from the ScrollView's own metrics
 * ({@link #computeVerticalScrollRange()}, {@code ...Extent()},
 * {@code ...Offset()}), so the thumb length is exactly the visible fraction
 * and its position is exactly the scroll fraction — identical mapping to a
 * web page, with no stale child-height guesses. The thumb is draggable 1:1,
 * tapping the track jumps it under the finger, and the bar stays visible on
 * every surface (home, Settings, Guide, app list, popup lists) whenever the
 * content overflows.
 */
final class SleekScrollView extends ScrollView {
    private static final float MIN_THUMB_DP = 24f;

    private final Paint thumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean draggingThumb;
    private float dragGrab;

    SleekScrollView(Context context) {
        super(context);
        setVerticalScrollBarEnabled(false);
        setHorizontalScrollBarEnabled(false);
        setScrollbarFadingEnabled(false);
        setOverScrollMode(View.OVER_SCROLL_NEVER);
        thumbPaint.setColor(0xD8FFFFFF);
        trackPaint.setColor(0x30FFFFFF);
    }

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    /**
     * @return {@code {trackTop, trackLength, thumbTop, thumbLength}} in view
     *         coordinates, or {@code null} when everything fits (no bar).
     */
    private float[] thumbMetrics() {
        int extent = computeVerticalScrollExtent();
        int range = computeVerticalScrollRange();
        if (extent <= 0 || range <= extent || getHeight() <= 0) return null;
        float inset = dp(3);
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
        float t = maxOffset <= 0 ? 0f
            : computeVerticalScrollOffset() / (float) maxOffset;
        if (t < 0f) t = 0f;
        if (t > 1f) t = 1f;
        float top = trackTop + (trackLen - len) * t;
        return new float[]{trackTop, trackLen, top, len};
    }

    private boolean inBar(MotionEvent ev) {
        // Generous grab zone on the right edge, but list rows keep their
        // right-side padding so buttons never sit underneath it.
        return ev.getX() >= getWidth() - dp(22);
    }

    @Override
    protected void onScrollChanged(int l, int t, int oldl, int oldt) {
        super.onScrollChanged(l, t, oldl, oldt);
        invalidate();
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
        invalidate();
    }

    @Override
    protected void dispatchDraw(Canvas canvas) {
        super.dispatchDraw(canvas);
        float[] m = thumbMetrics();
        if (m == null) return;
        float width = dp(5);
        float right = getWidth() - dp(3);
        canvas.drawRoundRect(right - width, m[0], right, m[0] + m[1],
            width / 2f, width / 2f, trackPaint);
        canvas.drawRoundRect(right - width, m[2], right, m[2] + m[3],
            width / 2f, width / 2f, thumbPaint);
    }

    private void scrollToThumbTop(float thumbTop, float[] m) {
        int extent = computeVerticalScrollExtent();
        int range = computeVerticalScrollRange();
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
        if (ev.getActionMasked() == MotionEvent.ACTION_DOWN && inBar(ev)) {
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
