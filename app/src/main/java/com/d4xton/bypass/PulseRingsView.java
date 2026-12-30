package com.d4xton.bypass;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.util.AttributeSet;
import android.view.View;

/**
 * Lightweight animated radar-ring decoration used by the intro and SuperUser overlays.
 * Purely visual: it never receives touches and has no logic dependencies.
 */
public class PulseRingsView extends View {
    private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final int[] colors = {
            0xFF22D3EE,
            0xFF8B5CF6,
            0xFF67E8F9
    };
    private long startNs;
    private boolean running;

    public PulseRingsView(Context context) {
        this(context, null);
    }

    public PulseRingsView(Context context, AttributeSet attrs) {
        super(context, attrs);
        init();
    }

    private void init() {
        ringPaint.setStyle(Paint.Style.STROKE);
        ringPaint.setStrokeWidth(dp(1.4f));
        ringPaint.setStrokeCap(Paint.Cap.ROUND);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }

    public void setRingColors(int... newColors) {
        if (newColors == null || newColors.length == 0) return;
        for (int i = 0; i < colors.length; i++) {
            colors[i] = newColors[i % newColors.length];
        }
        invalidate();
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        running = true;
        startNs = System.nanoTime();
        postInvalidateOnAnimation();
    }

    @Override
    protected void onDetachedFromWindow() {
        running = false;
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int w = getWidth();
        int h = getHeight();
        if (w <= 0 || h <= 0) return;

        float cx = w / 2f;
        float cy = h / 2f;
        float maxR = Math.min(w, h) * 0.48f;
        float t = ((System.nanoTime() - startNs) / 1_000_000_000f) % 1000f;

        for (int i = 0; i < 3; i++) {
            float phase = (t * 0.55f + i / 3f) % 1f;
            float radius = maxR * (0.28f + 0.72f * phase);
            int alpha = (int) (200f * (1f - phase) * (1f - phase));
            ringPaint.setColor(withAlpha(colors[i % colors.length], alpha));
            canvas.drawCircle(cx, cy, radius, ringPaint);
        }

        ringPaint.setColor(withAlpha(colors[0], 135));
        canvas.drawCircle(cx, cy, maxR * 0.24f, ringPaint);
        ringPaint.setColor(withAlpha(colors[1], 55));
        ringPaint.setStrokeWidth(dp(6f));
        canvas.drawCircle(cx, cy, maxR * 0.30f, ringPaint);
        ringPaint.setStrokeWidth(dp(1.4f));

        if (running) postInvalidateOnAnimation();
    }

    private static int withAlpha(int color, int alpha) {
        int a = Math.max(0, Math.min(255, alpha));
        return (color & 0x00FFFFFF) | (a << 24);
    }

    private float dp(float value) {
        return value * getResources().getDisplayMetrics().density;
    }
}
