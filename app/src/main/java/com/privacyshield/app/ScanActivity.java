package com.privacyshield.app;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.LinearLayout;

public class ScanActivity extends Activity {

    private LinearLayout root;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTitle("فحص الجهاز");
        scan();
    }

    private void scan() {
        root = Ui.page(this);
        root.addView(Ui.text(this, "⏳ جاري فحص الجهاز وكل التطبيقات…", 18, Ui.PRIMARY, true));
        Handler main = new Handler(Looper.getMainLooper());
        new Thread(() -> {
            Scanner.Result r = Scanner.run(getApplicationContext());
            main.post(() -> {
                if (!isFinishing()) show(r);
            });
        }).start();
    }

    private void show(Scanner.Result r) {
        root = Ui.page(this);

        int high = 0, medium = 0, deviceIssues = 0;
        for (Scanner.AppFinding f : r.apps) {
            if (f.level() == Scanner.RISK_HIGH) high++;
            else if (f.level() == Scanner.RISK_MEDIUM) medium++;
        }
        for (Scanner.DeviceCheck c : r.device) if (!c.ok) deviceIssues++;
        Prefs.saveScan(this, high, medium, deviceIssues);

        int color = high > 0 ? Ui.RED : (medium > 0 || deviceIssues > 0 ? Ui.ORANGE : Ui.GREEN);
        LinearLayout summary = Ui.card(this, color);
        String headline = high > 0 ? "🔴 فيه تطبيقات خطيرة محتاجة مراجعة فورًا"
                : (medium > 0 || deviceIssues > 0 ? "🟠 فيه نقاط محتاجة انتباه" : "🟢 الجهاز يبدو سليمًا");
        summary.addView(Ui.text(this, headline, 19, color, true));
        summary.addView(Ui.text(this, "تم فحص " + r.scannedApps + " تطبيق\n"
                + "خطورة عالية: " + high + "   •   متوسطة: " + medium + "\n"
                + "مشاكل في إعدادات الجهاز: " + deviceIssues, 14, Ui.GREY, false));
        summary.addView(Ui.button(this, "إعادة الفحص", Ui.PRIMARY, v -> scan()));
        root.addView(summary);

        // Device checks
        root.addView(Ui.text(this, "إعدادات الجهاز", 18, Ui.PRIMARY, true));
        root.addView(Ui.space(this, 6));
        for (Scanner.DeviceCheck c : r.device) {
            LinearLayout card = Ui.card(this, c.ok ? Ui.GREEN : Ui.ORANGE);
            card.addView(Ui.text(this, (c.ok ? "✅ " : "⚠️ ") + c.title, 16, c.ok ? Ui.GREEN : Ui.ORANGE, true));
            card.addView(Ui.text(this, c.detail, 14, Ui.GREY, false));
            if (!c.ok && c.settingsAction != null) {
                final String action = c.settingsAction;
                LinearLayout row = Ui.row(this);
                row.addView(Ui.smallButton(this, "فتح الإعدادات", Ui.ORANGE, v -> AppUtils.openSettings(this, action)));
                card.addView(row);
            }
            root.addView(card);
        }

        // Apps
        root.addView(Ui.space(this, 8));
        root.addView(Ui.text(this, "التطبيقات (الأخطر أولًا)", 18, Ui.PRIMARY, true));
        root.addView(Ui.text(this,
                "وجود صلاحية مش معناه إن التطبيق جاسوس (واتساب مثلًا محتاج الكاميرا). "
                        + "ركّز على أي تطبيق مش فاكر إنك ثبّته، أو مخفي، أو متثبت من برّه المتجر.",
                13, Ui.GREY, false));
        root.addView(Ui.space(this, 6));

        if (r.apps.isEmpty()) {
            root.addView(Ui.text(this, "لا توجد تطبيقات بصلاحيات حساسة.", 15, Ui.GREEN, false));
        }
        for (Scanner.AppFinding f : r.apps) {
            int lvl = f.level();
            int c = lvl == Scanner.RISK_HIGH ? Ui.RED : lvl == Scanner.RISK_MEDIUM ? Ui.ORANGE : Ui.GREY;
            String tag = lvl == Scanner.RISK_HIGH ? "خطورة عالية" : lvl == Scanner.RISK_MEDIUM ? "خطورة متوسطة" : "منخفضة";
            LinearLayout card = Ui.card(this, c);
            card.addView(Ui.text(this, f.label + "  —  " + tag, 16, c, true));
            card.addView(Ui.text(this, f.pkg, 12, Ui.GREY, false));
            StringBuilder sb = new StringBuilder();
            for (String reason : f.reasons) sb.append("• ").append(reason).append('\n');
            card.addView(Ui.text(this, sb.toString().trim(), 14, Ui.GREY, false));
            LinearLayout row = Ui.row(this);
            final String pkg = f.pkg;
            row.addView(Ui.smallButton(this, "الصلاحيات", Ui.PRIMARY, v -> AppUtils.openAppDetails(this, pkg)));
            row.addView(Ui.smallButton(this, "حذف التطبيق", Ui.RED, v -> AppUtils.requestUninstall(this, pkg)));
            card.addView(row);
            root.addView(card);
        }
    }
}
