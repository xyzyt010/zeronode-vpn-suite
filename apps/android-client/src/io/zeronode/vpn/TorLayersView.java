package io.zeronode.vpn;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.View;

/**
 * Tor onion visual for the top of the map: Entry - Middle - Exit dots on a
 * line. Progress fills the line purple 0->1; dots light as the fill passes
 * them. Only the exit IP is shown (typed) — per-hop IPs are hidden by Tor's
 * design (SOCKS does not expose live circuit IPs).
 */
final class TorLayersView extends View {
    static final int PURPLE = 0xFFA855F7;
    static final int PURPLE_LIGHT = 0xFFC084FC;
    static final int GREY_TRACK = 0xFF3A3F47;
    static final int GREY_LABEL = 0xFF9AA3AD;

    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint dotPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF pillRect = new RectF();

    private float progress;
    private String exitIp = "";

    TorLayersView(Context context) {
        super(context);
        setBackgroundColor(android.graphics.Color.TRANSPARENT);
        trackPaint.setColor(GREY_TRACK);
        fillPaint.setColor(PURPLE);
        dotPaint.setColor(GREY_TRACK);
        labelPaint.setColor(GREY_LABEL);
        labelPaint.setTextSize(10f * getResources().getDisplayMetrics().density);
        labelPaint.setTextAlign(Paint.Align.CENTER);
    }

    void setProgress(float p, String ip) {
        float clamped = Math.max(0f, Math.min(1f, p));
        boolean changed = Math.abs(clamped - progress) > 0.001f
            || (ip == null ? "" : ip).equals(exitIp) == false;
        progress = clamped;
        exitIp = ip == null ? "" : ip;
        if (changed) invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;
        float d = getResources().getDisplayMetrics().density;
        // Pill background (observed on map).
        pillRect.set(0, 0, w, h);
        Paint pill = new Paint(Paint.ANTI_ALIAS_FLAG);
        pill.setColor(0xE014181E);
        canvas.drawRoundRect(pillRect, 10f * d, 10f * d, pill);

        float padX = 16f * d;
        float lineY = 16f * d;
        float lineW = w - padX * 2f;
        float lineH = Math.max(2.5f * d, 3f);
        float lineTop = lineY - lineH / 2f;
        float lineBot = lineY + lineH / 2f;
        // Track.
        canvas.drawRoundRect(padX, lineTop, padX + lineW, lineBot, lineH / 2f, lineH / 2f, trackPaint);
        // Purple fill 0->1 (smooth).
        float fillTop = lineTop;
        float fillW = lineW * progress;
        if (fillW > 0.5f) {
            canvas.drawRoundRect(padX, fillTop, padX + fillW, lineBot, lineH / 2f, lineH / 2f, fillPaint);
        }
        float[][] dots = {
            {padX, 0f},
            {padX + lineW * 0.5f, 0f},
            {padX + lineW, 0f}
        };
        String[] labels = {"Entry", "Middle", "Exit"};
        float[] thresholds = {0.02f, 0.5f, 0.92f};
        for (int i = 0; i < 3; i++) {
            float cx = dots[i][0];
            boolean lit = progress >= thresholds[i];
            dotPaint.setColor(lit ? PURPLE_LIGHT : GREY_TRACK);
            canvas.drawCircle(cx, lineY, 6f * d, dotPaint);
            dotPaint.setColor(lit ? PURPLE : GREY_TRACK);
            canvas.drawCircle(cx, lineY, 3.5f * d, dotPaint);
            labelPaint.setColor(lit ? 0xFFE9D5FF : GREY_LABEL);
            canvas.drawText(labels[i], cx, lineY + 22f * d, labelPaint);
        }
        // Exit IP (only known hop) below labels, monospaced-ish via sans.
        if (exitIp != null && exitIp.length() > 0 && !"-".equals(exitIp)) {
            labelPaint.setColor(0xFFE8EAED);
            labelPaint.setTextSize(11f * d);
            canvas.drawText(exitIp, padX + lineW, lineY + 36f * d, labelPaint);
        }
    }

    @Override
    protected void onMeasure(int widthSpec, int heightSpec) {
        float d = getResources().getDisplayMetrics().density;
        int w = MeasureSpec.getSize(widthSpec);
        int h = (int) (56f * d);
        super.onMeasure(MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY),
            MeasureSpec.makeMeasureSpec(h, MeasureSpec.EXACTLY));
    }
}
