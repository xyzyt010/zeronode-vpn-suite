package io.zeronode.vpn;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.drawable.Drawable;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;

/**
 * Tor onion visual for the top of the map: Entry - Middle - Exit nodes on a
 * line. The line fills purple and the nodes light as the fill passes them
 * (Entry first, then Middle, then Exit). When the exit is ready the Exit node
 * becomes a purple Tor icon instead of a dot. No user IP is shown here — the
 * per-hop addresses are never available through the SOCKS interface, and the
 * pre-connect public IP must not be leaked into this widget.
 */
final class TorLayersView extends View {
    static final int PURPLE = 0xFFA855F7;
    static final int PURPLE_LIGHT = 0xFFC084FC;
    static final int GREY_TRACK = 0xFF3A3F47;
    static final int GREY_LABEL = 0xFF9AA3AD;

    private final Paint pillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dotPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF pillRect = new RectF();

    private float progress;
    private float shownProgress;
    private ValueAnimator progressAnim;
    private Drawable torIcon;

    TorLayersView(Context context) {
        super(context);
        setBackgroundColor(android.graphics.Color.TRANSPARENT);
        pillPaint.setColor(0xE614181E);
        trackPaint.setColor(GREY_TRACK);
        fillPaint.setColor(PURPLE);
        labelPaint.setTextAlign(Paint.Align.CENTER);
        try {
            Drawable d = context.getDrawable(R.drawable.ic_proto_tor);
            if (d != null) {
                d = d.mutate();
                d.setColorFilter(PURPLE_LIGHT, android.graphics.PorterDuff.Mode.SRC_IN);
                torIcon = d;
            }
        } catch (Exception ignored) {
        }
    }

    /** {@code ip} is accepted for call-site stability but never rendered. */
    void setProgress(float p, String ip) {
        float clamped = Math.max(0f, Math.min(1f, p));
        if (Math.abs(clamped - progress) < 0.001f) {
            invalidate();
            return;
        }
        progress = clamped;
        if (progressAnim != null) progressAnim.cancel();
        final float from = shownProgress;
        progressAnim = ValueAnimator.ofFloat(0f, 1f);
        progressAnim.setDuration(380);
        progressAnim.setInterpolator(new AccelerateDecelerateInterpolator());
        progressAnim.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override public void onAnimationUpdate(ValueAnimator animation) {
                float f = (Float) animation.getAnimatedValue();
                shownProgress = from + (progress - from) * f;
                invalidate();
            }
        });
        progressAnim.start();
        invalidate();
    }

    @Override
    protected void onDetachedFromWindow() {
        if (progressAnim != null) progressAnim.cancel();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;
        float d = getResources().getDisplayMetrics().density;
        pillRect.set(0, 0, w, h);
        canvas.drawRoundRect(pillRect, 12f * d, 12f * d, pillPaint);

        float padX = 18f * d;
        float lineY = 17f * d;
        float lineW = w - padX * 2f;
        float lineH = Math.max(3f * d, 3.5f);
        float lineTop = lineY - lineH / 2f;
        float lineBot = lineY + lineH / 2f;
        canvas.drawRoundRect(padX, lineTop, padX + lineW, lineBot,
            lineH / 2f, lineH / 2f, trackPaint);
        float fillW = lineW * shownProgress;
        if (fillW > 0.5f) {
            canvas.drawRoundRect(padX, lineTop, padX + fillW, lineBot,
                lineH / 2f, lineH / 2f, fillPaint);
        }
        float[] xs = {padX, padX + lineW * 0.5f, padX + lineW};
        String[] labels = {"Entry", "Middle", "Exit"};
        float[] thresholds = {0.02f, 0.5f, 0.92f};
        boolean done = shownProgress >= 0.999f;
        labelPaint.setTextSize(10.5f * d);
        for (int i = 0; i < 3; i++) {
            boolean lit = shownProgress >= thresholds[i];
            if (i == 2 && done && torIcon != null) {
                // Exit reached: show the purple Tor glyph in place of the dot.
                float half = 9.5f * d;
                torIcon.setBounds(Math.round(xs[i] - half), Math.round(lineY - half),
                    Math.round(xs[i] + half), Math.round(lineY + half));
                torIcon.draw(canvas);
            } else {
                dotPaint.setColor(lit ? PURPLE_LIGHT : GREY_TRACK);
                canvas.drawCircle(xs[i], lineY, 6.5f * d, dotPaint);
                dotPaint.setColor(lit ? PURPLE : 0xFF2A2E36);
                canvas.drawCircle(xs[i], lineY, 3.8f * d, dotPaint);
            }
            labelPaint.setColor(lit ? 0xFFF3E8FF : GREY_LABEL);
            canvas.drawText(labels[i], xs[i], lineY + 24f * d, labelPaint);
        }
    }

    @Override
    protected void onMeasure(int widthSpec, int heightSpec) {
        float d = getResources().getDisplayMetrics().density;
        int w = MeasureSpec.getSize(widthSpec);
        int h = (int) (64f * d);
        super.onMeasure(MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY),
            MeasureSpec.makeMeasureSpec(h, MeasureSpec.EXACTLY));
    }
}