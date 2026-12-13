package io.zeronode.vpn;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.graphics.RectF;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;

/**
 * Proper animated padlock: a real shackle that swings open around its right
 * hinge (and swings shut) instead of swapping two static glyphs. The body and
 * shackle share one tint; the keyhole is punched through an isolated layer.
 */
final class AnimatedLockView extends View {
    private final Paint bodyPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shacklePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint holePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path bodyPath = new Path();
    private final Path shacklePath = new Path();
    private final RectF tmpRect = new RectF();

    /** 0 = locked (shackle down), 1 = unlocked (shackle swung open). */
    private float openAmount = 1f;
    private ValueAnimator animator;

    AnimatedLockView(Context context) {
        super(context);
        shacklePaint.setStyle(Paint.Style.STROKE);
        shacklePaint.setStrokeCap(Paint.Cap.ROUND);
        holePaint.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.CLEAR));
        setTintColor(0xFFFF5B5B);
    }

    void setTintColor(int color) {
        bodyPaint.setColor(color);
        shacklePaint.setColor(color);
        invalidate();
    }

    void setLocked(boolean locked, boolean animate) {
        float target = locked ? 0f : 1f;
        if (animator != null) {
            animator.cancel();
            animator = null;
        }
        if (!animate || Math.abs(openAmount - target) < 0.001f) {
            openAmount = target;
            invalidate();
            return;
        }
        animator = ValueAnimator.ofFloat(openAmount, target);
        animator.setDuration(460L);
        animator.setInterpolator(new AccelerateDecelerateInterpolator());
        animator.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override public void onAnimationUpdate(ValueAnimator a) {
                openAmount = (Float) a.getAnimatedValue();
                invalidate();
            }
        });
        animator.start();
    }

    @Override
    protected void onDetachedFromWindow() {
        if (animator != null) {
            animator.cancel();
            animator = null;
        }
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;
        float size = Math.min(w, h);
        float cx = w * 0.5f;
        float bodyW = size * 0.56f;
        float bodyH = size * 0.42f;
        float bodyLeft = cx - bodyW * 0.5f;
        float bodyRight = cx + bodyW * 0.5f;
        float bodyTop = h * 0.5f + size * 0.03f;
        float bodyBottom = bodyTop + bodyH;
        float radius = bodyW * 0.5f;
        float hingeY = bodyTop + size * 0.02f;
        float hingeX = cx + radius;

        shacklePaint.setStrokeWidth(Math.max(2f, size * 0.085f));

        // Shackle: upper semicircle, swung around the right hinge when open.
        shacklePath.reset();
        tmpRect.set(cx - radius, hingeY - radius, cx + radius, hingeY + radius);
        shacklePath.addArc(tmpRect, 180f, 180f);
        canvas.save();
        canvas.rotate(-58f * openAmount, hingeX, hingeY);
        canvas.drawPath(shacklePath, shacklePaint);
        canvas.restore();

        // Body with a punched keyhole (isolated layer so CLEAR cannot erase
        // the map drawn underneath this view).
        int layer = canvas.saveLayer(0, 0, w, h, null);
        bodyPath.reset();
        tmpRect.set(bodyLeft, bodyTop, bodyRight, bodyBottom);
        bodyPath.addRoundRect(tmpRect, size * 0.09f, size * 0.09f, Path.Direction.CW);
        canvas.drawPath(bodyPath, bodyPaint);
        float keyX = cx;
        float keyY = bodyTop + bodyH * 0.36f;
        canvas.drawCircle(keyX, keyY, size * 0.055f, holePaint);
        tmpRect.set(keyX - size * 0.022f, keyY, keyX + size * 0.022f,
            bodyTop + bodyH * 0.68f);
        canvas.drawRoundRect(tmpRect, size * 0.02f, size * 0.02f, holePaint);
        canvas.restoreToCount(layer);
    }
}
