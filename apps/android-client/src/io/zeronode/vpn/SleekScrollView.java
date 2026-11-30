package io.zeronode.vpn;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ScrollView;

/**
 * ScrollView with a read-only, viewport-pinned vertical scroll indicator.
 *
 * <p>The scrollbar is strictly for viewing: it never intercepts or consumes
 * touch events. Geometry comes from the child's actual content height and the
 * ScrollView's visible viewport height, with the canvas translated back by
 * {@code (getScrollX(), getScrollY())} during draw so the track and thumb stay
 * anchored to the viewport at all scroll positions.</p>
 */
final class SleekScrollView extends ScrollView {
    /** Tiny floor so even very long lists stay visible without inflating normal thumbs. */
    private static final float MIN_THUMB_DP = 8f;
    /** Visual width of track and thumb. */
    private static final float BAR_WIDTH_DP = 3.5f;
    private static final float TRACK_INSET_DP = 5f;
    private static final float TRACK_RIGHT_DP = 3f;

    private final Paint thumbPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private boolean barEnabled = true;
    private int topInsetPx;
    private int bottomInsetPx;
    private View hookedChild;

    private final View.OnLayoutChangeListener childLayoutListener = new View.OnLayoutChangeListener() {
        @Override
        public void onLayoutChange(
            View v, int l, int t, int r, int b,
            int ol, int ot, int or, int ob
        ) {
            if ((b - t) != (ob - ot) && barEnabled) {
                postInvalidateOnAnimation();
            }
        }
    };

    SleekScrollView(Context context) {
        super(context);
        setVerticalScrollBarEnabled(false);
        setHorizontalScrollBarEnabled(false);
        setScrollbarFadingEnabled(false);
        setOverScrollMode(View.OVER_SCROLL_NEVER);
        thumbPaint.setColor(0xCCFFFFFF);
        trackPaint.setColor(0x28FFFFFF);
    }

    /** Optional toggle if a container ever needs to suppress the indicator. */
    void setBarEnabled(boolean enabled) {
        if (this.barEnabled == enabled) return;
        this.barEnabled = enabled;
        invalidate();
    }

    boolean isBarEnabled() {
        return barEnabled;
    }

    /** Inset the visible track away from system status/navigation bars on full-bleed screens. */
    void setBarInsets(int topPx, int bottomPx) {
        int nextTop = Math.max(0, topPx);
        int nextBottom = Math.max(0, bottomPx);
        if (topInsetPx == nextTop && bottomInsetPx == nextBottom) return;
        topInsetPx = nextTop;
        bottomInsetPx = nextBottom;
        if (barEnabled) invalidate();
    }

    private float dp(float v) {
        return v * getResources().getDisplayMetrics().density;
    }

    /**
     * Resolve scroll geometry from the child's actual laid-out height (plus any
     * vertical margins) and the ScrollView's visible viewport height.
     *
     * @return {@code {range, extent, offset}}
     */
    private int[] scrollGeometry() {
        int visible = getHeight() - getPaddingTop() - getPaddingBottom();
        if (visible <= 0) return new int[]{0, 0, 0};

        View child = getChildAt(0);
        int range = 0;
        if (child != null) {
            int margins = 0;
            ViewGroup.LayoutParams raw = child.getLayoutParams();
            if (raw instanceof ViewGroup.MarginLayoutParams) {
                ViewGroup.MarginLayoutParams mlp = (ViewGroup.MarginLayoutParams) raw;
                margins = mlp.topMargin + mlp.bottomMargin;
            }
            range = child.getHeight() + margins;
        }
        if (range <= 0) {
            range = computeVerticalScrollRange();
        }
        int maxOffset = Math.max(0, range - visible);
        int offset = Math.max(0, Math.min(getScrollY(), maxOffset));
        return new int[]{range, visible, offset};
    }

    /**
     * Compute {@code {trackTop, trackLength, thumbTop, thumbLength}} in
     * viewport coordinates, or {@code null} when content fits without scrolling.
     */
    static float[] computeThumb(
        int viewHeight,
        int range,
        int extent,
        int offset,
        float topMargin,
        float bottomMargin,
        float minThumbPx
    ) {
        if (viewHeight <= 0 || extent <= 0 || range <= extent) return null;
        float trackTop = topMargin;
        float trackLen = viewHeight - topMargin - bottomMargin;
        if (trackLen <= minThumbPx) {
            trackTop = 0f;
            trackLen = viewHeight;
        }
        if (trackLen <= 0f) return null;

        float len = trackLen * (extent / (float) range);
        float minLen = Math.min(trackLen, Math.max(1f, minThumbPx));
        if (len < minLen) len = minLen;
        if (len > trackLen) len = trackLen;

        int maxOffset = range - extent;
        float t = maxOffset <= 0 ? 0f : offset / (float) maxOffset;
        if (t < 0f) t = 0f;
        if (t > 1f) t = 1f;
        float top = trackTop + (trackLen - len) * t;
        return new float[]{trackTop, trackLen, top, len};
    }

    private float[] thumbMetrics() {
        if (!barEnabled || getHeight() <= 0) return null;
        int[] geo = scrollGeometry();
        float inset = dp(TRACK_INSET_DP);
        float topMargin = topInsetPx + inset;
        float bottomMargin = bottomInsetPx + inset;
        return computeThumb(
            getHeight(), geo[0], geo[1], geo[2],
            topMargin, bottomMargin, dp(MIN_THUMB_DP)
        );
    }

    private void attachChildListener() {
        View child = getChildAt(0);
        if (child == hookedChild) return;
        if (hookedChild != null) {
            hookedChild.removeOnLayoutChangeListener(childLayoutListener);
        }
        hookedChild = child;
        if (hookedChild != null) {
            hookedChild.addOnLayoutChangeListener(childLayoutListener);
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        if (hookedChild != null) {
            hookedChild.removeOnLayoutChangeListener(childLayoutListener);
            hookedChild = null;
        }
        super.onDetachedFromWindow();
    }

    @Override
    protected void onScrollChanged(int l, int t, int oldl, int oldt) {
        super.onScrollChanged(l, t, oldl, oldt);
        if (barEnabled) invalidate();
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (barEnabled) invalidate();
    }

    @Override
    protected void onLayout(boolean changed, int l, int t, int r, int b) {
        super.onLayout(changed, l, t, r, b);
        attachChildListener();
        if (barEnabled) postInvalidateOnAnimation();
    }

    @Override
    protected void dispatchDraw(Canvas canvas) {
        super.dispatchDraw(canvas);
        float[] m = thumbMetrics();
        if (m == null) return;
        float width = dp(BAR_WIDTH_DP);
        float right = getWidth() - dp(TRACK_RIGHT_DP);
        float left = right - width;
        float radius = width * 0.5f;
        // Android translates the ScrollView canvas by (-scrollX, -scrollY)
        // before calling dispatchDraw, so translate back into viewport coords.
        canvas.save();
        canvas.translate(getScrollX(), getScrollY());
        canvas.drawRoundRect(left, m[0], right, m[0] + m[1], radius, radius, trackPaint);
        canvas.drawRoundRect(left, m[2], right, m[2] + m[3], radius, radius, thumbPaint);
        canvas.restore();
    }
}
