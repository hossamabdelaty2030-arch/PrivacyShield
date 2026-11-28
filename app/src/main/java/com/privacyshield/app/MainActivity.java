package com.privacyshield.app;

import android.app.Activity;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.format.DateUtils;
import android.widget.LinearLayout;

public class MainActivity extends Activity {

    private static final int REQ_NOTIF = 7;
    private static final int REQ_VPN = 8;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Notifier.createChannels(this);
        ShieldJobService.schedule(this);
        if (Prefs.isFirstRun(this)) {
            // Protection starts by itself: no setup needed for the basic layers.
            Prefs.setFirstRunDone(this);
            Prefs.setMonitorEnabled(this, true);
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        keepLayersAlive();
        render();
    }

    /** Restarts any layer that is switched on but was stopped by the system. */
    private void keepLayersAlive() {
        if (Prefs.isMonitorEnabled(this)) {
            try {
                MonitorService.start(this);
            } catch (Exception ignored) {
            }
        }
        if (Prefs.isWebShieldEnabled(this) && !WebShieldVpn.running) {
            try {
                if (VpnService.prepare(this) == null) WebShieldVpn.start(this);
            } catch (Exception ignored) {
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        render();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                Prefs.setWebShieldEnabled(this, true);
                WebShieldVpn.start(this);
            } else {
                Prefs.setWebShieldEnabled(this, false);
            }
            render();
        }
    }

    // ---------------------------------------------------------------- actions

    private void enableAll() {
        Prefs.setMonitorEnabled(this, true);
        MonitorService.start(this);
        ShieldJobService.schedule(this);
        enableWebShield();
        render();
    }

    private void enableWebShield() {
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            try {
                startActivityForResult(consent, REQ_VPN);
            } catch (Exception e) {
                Prefs.setWebShieldEnabled(this, false);
            }
        } else {
            Prefs.setWebShieldEnabled(this, true);
            WebShieldVpn.start(this);
        }
    }

    // ---------------------------------------------------------------- state

    private boolean notificationsAllowed() {
        if (Build.VERSION.SDK_INT >= 33) {
            return checkSelfPermission("android.permission.POST_NOTIFICATIONS") == PackageManager.PERMISSION_GRANTED;
        }
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        return nm.areNotificationsEnabled();
    }

    private boolean isDefaultBrowser() {
        try {
            ResolveInfo ri = getPackageManager().resolveActivity(
                    new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")), PackageManager.MATCH_DEFAULT_ONLY);
            return ri != null && ri.activityInfo != null && getPackageName().equals(ri.activityInfo.packageName);
        } catch (Exception e) {
            return false;
        }
    }

    private int securityScore(boolean monitor, boolean web, boolean links) {
        int s = 100;
        s -= Math.min(60, 30 * Prefs.lastHigh(this));
        s -= Math.min(30, 10 * Prefs.lastMedium(this));
        s -= Math.min(20, 5 * Prefs.lastDeviceIssues(this));
        if (!monitor) s -= 15;
        if (!web) s -= 15;
        if (!links) s -= 5;
        if (Prefs.lastScanTime(this) == 0) s -= 10;
        return Math.max(0, Math.min(100, s));
    }

    // ---------------------------------------------------------------- UI

    private void render() {
        LinearLayout root = Ui.page(this);
        boolean monitor = Prefs.isMonitorEnabled(this);
        boolean web = Prefs.isWebShieldEnabled(this);
        boolean links = isDefaultBrowser();
        boolean allOn = monitor && web;
        int score = securityScore(monitor, web, links);
        boolean threats = Prefs.lastHigh(this) > 0;

        root.addView(Ui.text(this, "🛡️ درع الخصوصية", 26, Ui.PRIMARY, true));
        root.addView(Ui.space(this, 8));

        // ---- big status
        int color = threats ? Ui.RED : (allOn && score >= 80 ? Ui.GREEN : Ui.ORANGE);
        LinearLayout status = Ui.card(this, color);
        String head = threats ? "⛔ فيه تطبيقات خطيرة على موبايلك"
                : allOn ? "✅ أنت محمي" : "⚠️ الحماية مش مكتملة";
        status.addView(Ui.text(this, head, 24, color, true));
        status.addView(Ui.text(this, "درجة الأمان: " + score + " / 100", 18, color, true));
        long last = Prefs.lastScanTime(this);
        status.addView(Ui.text(this,
                "آخر فحص: " + (last == 0 ? "لم يتم بعد" : DateUtils.getRelativeTimeSpanString(last))
                        + "\nمواقع خطيرة تم منعها: " + Prefs.blockedCount(this)
                        + "\nقاعدة بيانات برامج التجسس: " + IocDbLabel(), 14, Ui.GREY, false));
        if (!allOn) {
            status.addView(Ui.space(this, 8));
            status.addView(Ui.button(this, "🛡️ فعّل الحماية الكاملة بضغطة واحدة", Ui.GREEN, v -> enableAll()));
        }
        if (threats) {
            status.addView(Ui.button(this, "عرض التطبيقات الخطيرة", Ui.RED,
                    v -> startActivity(new Intent(this, ScanActivity.class))));
        }
        root.addView(status);

        root.addView(Ui.button(this, "🔍 فحص الجهاز الآن", Ui.PRIMARY,
                v -> startActivity(new Intent(this, ScanActivity.class))));
        root.addView(Ui.button(this, "🔗 افحص رابط قبل ما تفتحه", Ui.PRIMARY,
                v -> startActivity(new Intent(this, LinkGuardActivity.class))));

        // ---- protection layers
        LinearLayout layers = Ui.card(this, Ui.PRIMARY);
        layers.addView(Ui.text(this, "طبقات الحماية", 18, Ui.PRIMARY, true));
        addLayer(layers, monitor, "📷 مراقبة الكاميرا والميكروفون",
                "تنبيه فوري لو اتشغلوا، وفحص لحظي لأي تطبيق جديد يتثبت.",
                monitor ? "إيقاف" : "تشغيل", () -> {
                    Prefs.setMonitorEnabled(this, !monitor);
                    if (monitor) MonitorService.stop(this);
                    else MonitorService.start(this);
                    render();
                });
        addLayer(layers, web, "🌐 درع التصفح",
                "بيمنع فتح المواقع الضارة ومواقع التصيّد، وبيقطع اتصال برامج التجسس بأصحابها. "
                        + "(هيظهر رمز مفتاح 🔑 فوق — ده طبيعي، الاتصال بيفضل على موبايلك.)",
                web ? "إيقاف" : "تشغيل", () -> {
                    if (web) {
                        Prefs.setWebShieldEnabled(this, false);
                        WebShieldVpn.stop(this);
                        render();
                    } else {
                        enableWebShield();
                    }
                });
        addLayer(layers, links, "🔗 فحص كل رابط تلقائيًا",
                "اختار \"درع الخصوصية\" كمتصفح افتراضي: أي رابط تضغطه في واتساب أو الرسايل يتفحص الأول.",
                links ? "تغيير" : "تفعيل",
                () -> AppUtils.openSettings(this, Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS));
        addLayer(layers, true, "🔄 فحص يومي تلقائي",
                "كل يوم: تحديث قاعدة بيانات برامج التجسس وفحص الجهاز كله من غير ما تفتح التطبيق.",
                null, null);
        if (web) {
            layers.addView(Ui.text(this,
                    "💡 لحماية أقوى: الإعدادات ← الشبكة ← VPN ← درع الخصوصية ← فعّل \"VPN دائم التشغيل\".",
                    13, Ui.GREY, false));
            layers.addView(Ui.button(this, "إعدادات VPN الدائم", Ui.GREY,
                    v -> AppUtils.openSettings(this, Settings.ACTION_VPN_SETTINGS)));
        }
        root.addView(layers);

        // ---- setup that improves detection
        boolean usage = AppUtils.hasUsageAccess(this);
        boolean notif = notificationsAllowed();
        if (!usage || !notif) {
            LinearLayout setup = Ui.card(this, Ui.ORANGE);
            setup.addView(Ui.text(this, "⚙️ خطوة صغيرة عشان الحماية تشتغل صح", 17, Ui.ORANGE, true));
            if (!notif) {
                setup.addView(Ui.text(this, "• اسمح بالإشعارات عشان التنبيهات توصلك.", 14, Ui.GREY, false));
                setup.addView(Ui.button(this, "السماح بالإشعارات", Ui.ORANGE, v -> openNotificationSettings()));
            }
            if (!usage) {
                setup.addView(Ui.text(this,
                        "• فعّل \"الوصول إلى بيانات الاستخدام\" لـ \"درع الخصوصية\" عشان نعرف مين اللي شغّل الكاميرا.",
                        14, Ui.GREY, false));
                setup.addView(Ui.button(this, "تفعيل بيانات الاستخدام", Ui.ORANGE,
                        v -> AppUtils.openSettings(this, Settings.ACTION_USAGE_ACCESS_SETTINGS)));
            }
            root.addView(setup);
        }
        LinearLayout battery = Ui.card(this, Ui.CARD_BG);
        battery.addView(Ui.text(this,
                "🔋 عشان الحماية ما تقفش: في إعدادات البطارية للتطبيق اختار \"بدون قيود\" "
                        + "(وفي شاومي/أوبو/ريلمي فعّل \"التشغيل التلقائي\").", 13, Ui.GREY, false));
        battery.addView(Ui.button(this, "إعدادات البطارية", Ui.GREY,
                v -> AppUtils.openAppDetails(this, getPackageName())));
        root.addView(battery);

        root.addView(Ui.button(this, "📋 سجل الحماية", Ui.PRIMARY,
                v -> startActivity(new Intent(this, LogActivity.class))));
        if (Build.VERSION.SDK_INT >= 31) {
            root.addView(Ui.button(this, "🔐 لوحة الخصوصية في أندرويد", Ui.PRIMARY,
                    v -> AppUtils.openSettings(this, "android.settings.PRIVACY_SETTINGS")));
        }
        root.addView(Ui.button(this, "💡 نصائح الحماية من الاختراق", Ui.PRIMARY,
                v -> startActivity(new Intent(this, TipsActivity.class))));

        root.addView(Ui.space(this, 8));
        root.addView(Ui.text(this,
                "🔒 التطبيق ما بيطلبش الكاميرا ولا الميكروفون ولا الصور ولا جهات الاتصال. "
                        + "الإنترنت بيُستخدم بس لفحص أسماء المواقع وتحديث قاعدة بيانات برامج التجسس — "
                        + "ولا معلومة شخصية بتخرج من موبايلك.", 12, Ui.GREY, false));
    }

    private String IocDbLabel() {
        long t = Prefs.dbUpdated(this);
        return t == 0 ? "النسخة المدمجة (" + IocDb.get(this).families + " عائلة)"
                : "اتحدثت " + DateUtils.getRelativeTimeSpanString(t) + " (" + IocDb.get(this).families + " عائلة)";
    }

    private void addLayer(LinearLayout parent, boolean on, String title, String desc, String action, Runnable r) {
        parent.addView(Ui.space(this, 8));
        parent.addView(Ui.text(this, (on ? "✅ " : "❌ ") + title, 16, on ? Ui.GREEN : Ui.RED, true));
        parent.addView(Ui.text(this, desc, 13, Ui.GREY, false));
        if (action != null) {
            LinearLayout row = Ui.row(this);
            row.addView(Ui.smallButton(this, action, on ? Ui.GREY : Ui.GREEN, v -> r.run()));
            parent.addView(row);
        }
    }

    private void openNotificationSettings() {
        if (Build.VERSION.SDK_INT >= 33 && shouldShowRequestPermissionRationale("android.permission.POST_NOTIFICATIONS")) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
            return;
        }
        if (Build.VERSION.SDK_INT >= 26) {
            Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
            if (AppUtils.safeStart(this, i)) return;
        }
        AppUtils.openAppDetails(this, getPackageName());
    }
}
