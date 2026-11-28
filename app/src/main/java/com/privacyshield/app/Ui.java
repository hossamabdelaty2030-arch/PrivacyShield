package com.privacyshield.app;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Small helpers to build simple screens in code (no extra libraries). */
public final class Ui {

    public static final int PRIMARY = Color.parseColor("#0B3D5C");
    public static final int GREEN = Color.parseColor("#2E7D32");
    public static final int ORANGE = Color.parseColor("#EF6C00");
    public static final int RED = Color.parseColor("#C62828");
    public static final int GREY = Color.parseColor("#546E7A");
    public static final int CARD_BG = Color.parseColor("#F3F6F9");

    private Ui() {}

    public static int dp(Activity a, int v) {
        return Math.round(v * a.getResources().getDisplayMetrics().density);
    }

    /** Creates a scrolling vertical page and sets it as the activity content. */
    public static LinearLayout page(Activity a) {
        ScrollView sv = new ScrollView(a);
        LinearLayout root = new LinearLayout(a);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = dp(a, 16);
        root.setPadding(p, p, p, p);
        root.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        sv.addView(root);
        a.setContentView(sv);
        return root;
    }

    public static TextView text(Activity a, String s, int sp, int color, boolean bold) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.2f);
        t.setTextDirection(View.TEXT_DIRECTION_RTL);
        t.setGravity(Gravity.START);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    public static LinearLayout card(Activity a, int accentColor) {
        LinearLayout c = new LinearLayout(a);
        c.setOrientation(LinearLayout.VERTICAL);
        int p = dp(a, 14);
        c.setPadding(p, p, p, p);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(CARD_BG);
        bg.setCornerRadius(dp(a, 12));
        bg.setStroke(dp(a, 2), accentColor);
        c.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(a, 12);
        c.setLayoutParams(lp);
        return c;
    }

    public static Button button(Activity a, String label, int color, View.OnClickListener l) {
        Button b = new Button(a);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTextColor(Color.WHITE);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(dp(a, 10));
        b.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(a, 52));
        lp.bottomMargin = dp(a, 10);
        b.setLayoutParams(lp);
        b.setOnClickListener(l);
        return b;
    }

    /** Small inline button for inside cards. */
    public static Button smallButton(Activity a, String label, int color, View.OnClickListener l) {
        Button b = button(a, label, color, l);
        b.setTextSize(14);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(a, 44), 1f);
        lp.setMargins(dp(a, 4), dp(a, 8), dp(a, 4), 0);
        b.setLayoutParams(lp);
        return b;
    }

    public static LinearLayout row(Activity a) {
        LinearLayout r = new LinearLayout(a);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        return r;
    }

    public static View space(Activity a, int h) {
        View v = new View(a);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(a, h)));
        return v;
    }
}
