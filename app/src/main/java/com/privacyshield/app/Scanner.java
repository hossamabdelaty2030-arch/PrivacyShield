package com.privacyshield.app;

import android.Manifest;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.provider.Settings;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Looks for the usual signs of spyware / stalkerware on Android:
 *  - apps with an accessibility service, notification access or device-admin rights
 *  - apps installed from outside a trusted store
 *  - apps that hide their icon
 *  - apps holding camera / microphone / SMS / location / files permissions
 *  - risky phone settings (no screen lock, USB debugging, root)
 */
public final class Scanner {

    public static final int RISK_HIGH = 3, RISK_MEDIUM = 2, RISK_LOW = 1, RISK_OK = 0;

    /** One phone-level check. */
    public static class DeviceCheck {
        public final String title, detail, settingsAction;
        public final boolean ok;

        DeviceCheck(String title, boolean ok, String detail, String settingsAction) {
            this.title = title;
            this.ok = ok;
            this.detail = detail;
            this.settingsAction = settingsAction;
        }
    }

    /** One app that needs review. */
    public static class AppFinding {
        public final String pkg, label;
        public final List<String> reasons = new ArrayList<>();
        public int score = 0;

        AppFinding(String pkg, String label) {
            this.pkg = pkg;
            this.label = label;
        }

        public int level() {
            if (score >= 7) return RISK_HIGH;
            if (score >= 4) return RISK_MEDIUM;
            if (score >= 1) return RISK_LOW;
            return RISK_OK;
        }
    }

    public static class Result {
        public final List<DeviceCheck> device = new ArrayList<>();
        public final List<AppFinding> apps = new ArrayList<>();
        public int scannedApps = 0;
    }

    private static final Set<String> TRUSTED_INSTALLERS = new HashSet<>(Arrays.asList(
            "com.android.vending",                // Google Play
            "com.google.android.feedback",
            "com.sec.android.app.samsungapps",    // Galaxy Store
            "com.huawei.appmarket",               // Huawei AppGallery
            "com.xiaomi.market", "com.xiaomi.mipicks",
            "com.heytap.market", "com.oppo.market", // OPPO / Realme
            "com.bbk.appstore", "com.vivo.appstore",
            "com.amazon.venezia"
    ));

    private Scanner() {}

    public static Result run(Context ctx) {
        Result r = new Result();
        ContentResolver cr = ctx.getContentResolver();
        PackageManager pm = ctx.getPackageManager();

        // ---------- special-access lists (the strongest spyware signals)
        Set<String> accessibilityPkgs = pkgsFromSetting(Settings.Secure.getString(cr,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES));
        Set<String> notifListenerPkgs = pkgsFromSetting(Settings.Secure.getString(cr,
                "enabled_notification_listeners"));
        Set<String> adminPkgs = new HashSet<>();
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
            List<ComponentName> admins = dpm.getActiveAdmins();
            if (admins != null) for (ComponentName c : admins) adminPkgs.add(c.getPackageName());
        } catch (Exception ignored) {
        }

        // ---------- device checks
        KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
        boolean secure = km != null && km.isDeviceSecure();
        r.device.add(new DeviceCheck("قفل الشاشة", secure,
                secure ? "الجهاز محمي برمز أو بصمة."
                        : "لا يوجد قفل شاشة! أي شخص يمسك الموبايل يقدر يثبت برنامج تجسس في دقيقة.",
                Settings.ACTION_SECURITY_SETTINGS));

        boolean adb = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1;
        r.device.add(new DeviceCheck("تصحيح USB (USB Debugging)", !adb,
                adb ? "مفعّل — يسمح بالتحكم في الجهاز من كمبيوتر. اقفله لو مش مبرمج."
                        : "مقفول.",
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));

        boolean dev = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1;
        r.device.add(new DeviceCheck("خيارات المطور", !dev,
                dev ? "مفعّلة — لو مش انت اللي فعّلتها، ده مؤشر إن حد اتعامل مع الجهاز."
                        : "مقفولة.",
                Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));

        boolean rooted = isRooted();
        r.device.add(new DeviceCheck("صلاحيات الروت (Root)", !rooted,
                rooted ? "يبدو أن الجهاز مكسور الحماية (Root). ده بيسمح لبرامج التجسس بالوصول لكل شيء."
                        : "لا توجد علامات روت.",
                null));

        r.device.add(new DeviceCheck("خدمات إمكانية الوصول المفعّلة", accessibilityPkgs.isEmpty(),
                accessibilityPkgs.isEmpty() ? "لا يوجد تطبيق يتحكم في الشاشة."
                        : accessibilityPkgs.size() + " تطبيق يقدر يقرأ كل اللي على الشاشة ويضغط بدالك. راجعهم تحت.",
                Settings.ACTION_ACCESSIBILITY_SETTINGS));

        r.device.add(new DeviceCheck("تطبيقات تقرأ الإشعارات", notifListenerPkgs.isEmpty(),
                notifListenerPkgs.isEmpty() ? "لا يوجد."
                        : notifListenerPkgs.size() + " تطبيق يقدر يقرأ رسايلك وأكواد التحقق من الإشعارات.",
                "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS"));

        r.device.add(new DeviceCheck("تطبيقات مسؤول الجهاز (Device Admin)", adminPkgs.isEmpty(),
                adminPkgs.isEmpty() ? "لا يوجد."
                        : adminPkgs.size() + " تطبيق له صلاحيات مسؤول (ممكن تمنع حذفه).",
                Settings.ACTION_SECURITY_SETTINGS));

        // ---------- app scan
        Specials sp = new Specials(accessibilityPkgs, notifListenerPkgs, adminPkgs);
        IocParser.Data ioc = IocDb.get(ctx);
        List<PackageInfo> pkgs;
        try {
            pkgs = getPackages(pm);
        } catch (Exception e) {
            pkgs = new ArrayList<>();
        }
        for (PackageInfo pi : pkgs) {
            AppFinding f = analyzeApp(ctx, pm, pi, sp, ioc);
            if (f == null) continue;
            r.scannedApps++;
            if (f.score > 0) r.apps.add(f);
        }
        Collections.sort(r.apps, (a, b) -> Integer.compare(b.score, a.score));
        return r;
    }

    /** Real-time check of a single app (used the moment a new app is installed). */
    @SuppressWarnings("deprecation")
    public static AppFinding scanSingle(Context ctx, String pkg) {
        try {
            PackageManager pm = ctx.getPackageManager();
            PackageInfo pi = pm.getPackageInfo(pkg, packageFlags());
            ContentResolver cr = ctx.getContentResolver();
            Specials sp = new Specials(
                    pkgsFromSetting(Settings.Secure.getString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)),
                    pkgsFromSetting(Settings.Secure.getString(cr, "enabled_notification_listeners")),
                    new HashSet<>());
            return analyzeApp(ctx, pm, pi, sp, IocDb.get(ctx));
        } catch (Exception e) {
            return null;
        }
    }

    private static final class Specials {
        final Set<String> accessibility, notif, admin;

        Specials(Set<String> a, Set<String> n, Set<String> d) {
            accessibility = a;
            notif = n;
            admin = d;
        }
    }

    private static final String[] SYSTEM_LIKE_NAMES = {"system", "update", "service", "android", "google",
            "settings", "wifi", "wi-fi", "sync", "battery", "security", "device", "framework",
            "النظام", "تحديث", "خدمة", "خدمات", "إعدادات", "الإعدادات", "البطارية"};

    /** Returns null for untouched pre-installed system apps (skipped). */
    private static AppFinding analyzeApp(Context ctx, PackageManager pm, PackageInfo pi, Specials sp,
                                         IocParser.Data ioc) {
        if (pi.packageName.equals(ctx.getPackageName())) return null;
        ApplicationInfo ai = pi.applicationInfo;
        if (ai == null) return null;
        String pkg = pi.packageName;
        boolean system = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        boolean updatedSystem = (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
        boolean special = sp.accessibility.contains(pkg) || sp.notif.contains(pkg) || sp.admin.contains(pkg);
        boolean knownSpy = ioc.packages.containsKey(pkg);
        // Pre-installed system apps are skipped unless they hold a special access or match the spyware list.
        if (system && !updatedSystem && !special && !knownSpy) return null;

        String label;
        try {
            label = pm.getApplicationLabel(ai).toString();
        } catch (Exception e) {
            label = pkg;
        }
        AppFinding f = new AppFinding(pkg, label);

        // ---- 1. signatures: known spyware (by package name or by the developer's signing certificate)
        if (knownSpy) {
            f.score += 20;
            f.reasons.add("⛔ برنامج تجسس معروف: " + ioc.packages.get(pkg) + " — احذفه فورًا");
        } else {
            for (String sha1 : certSha1s(pi)) {
                String fam = ioc.certs.get(sha1);
                if (fam != null) {
                    f.score += 20;
                    f.reasons.add("⛔ موقّع بشهادة برنامج التجسس " + fam + " (حتى لو غيّر اسمه) — احذفه فورًا");
                    break;
                }
            }
        }

        // ---- 2. powerful accesses
        if (sp.accessibility.contains(pkg)) {
            f.score += 4;
            f.reasons.add("🔴 مفعّل له \"إمكانية الوصول\": يقدر يشوف كل اللي على الشاشة ويتحكم فيها");
        }
        if (sp.notif.contains(pkg)) {
            f.score += 3;
            f.reasons.add("🔴 يقرأ كل الإشعارات (رسايل، واتساب، أكواد تحقق)");
        }
        if (sp.admin.contains(pkg)) {
            f.score += 3;
            f.reasons.add("🔴 مسؤول جهاز (Device Admin) — اقفل الصلاحية دي قبل الحذف");
        }

        // ---- 3. behaviour (catches unknown malware that no database knows yet)
        boolean sideloaded = false, hidden = false;
        if (!system) {
            String installer = installerOf(pm, pkg);
            if (installer == null || !TRUSTED_INSTALLERS.contains(installer)) {
                sideloaded = true;
                f.score += 2;
                f.reasons.add("🟠 متثبت من خارج المتجر الرسمي (ملف APK)");
            }
            if (pm.getLaunchIntentForPackage(pkg) == null) {
                hidden = true;
                f.score += 3;
                f.reasons.add("🟠 مخفي: ليس له أيقونة على الشاشة الرئيسية");
            }
            if (sideloaded) {
                String l = label.toLowerCase(java.util.Locale.ROOT);
                for (String w : SYSTEM_LIKE_NAMES) {
                    if (l.contains(w)) {
                        f.score += 3;
                        f.reasons.add("🔴 اسمه بيقلّد تطبيقات النظام (\"" + label + "\") مع إنه مش من النظام");
                        break;
                    }
                }
            }
            if (ai.targetSdkVersion > 0 && ai.targetSdkVersion < 23) {
                f.score += 2;
                f.reasons.add("🟠 معمول لأندرويد قديم جدًا عشان ياخد الصلاحيات من غير ما يسألك");
            }
            if ((ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                f.score += 1;
                f.reasons.add("🟠 نسخة تجريبية للمطورين (مش نسخة رسمية)");
            }
            if (isDebugSigned(pi)) {
                f.score += 2;
                f.reasons.add("🟠 موقّع بشهادة تجريبية مش بشهادة شركة حقيقية");
            }
        }

        Set<String> granted = grantedPermissions(pi);
        boolean overlay = requested(pi, "android.permission.SYSTEM_ALERT_WINDOW");
        boolean sms = granted.contains(Manifest.permission.READ_SMS) || granted.contains(Manifest.permission.RECEIVE_SMS);
        if (granted.contains(Manifest.permission.CAMERA)) {
            f.score += 2;
            f.reasons.add("📷 مسموح له بالكاميرا");
        }
        if (granted.contains(Manifest.permission.RECORD_AUDIO)) {
            f.score += 2;
            f.reasons.add("🎙️ مسموح له بالميكروفون");
        }
        if (sms) {
            f.score += 2;
            f.reasons.add("✉️ يقرأ رسائل SMS (وأكواد التحقق)");
        }
        if (granted.contains("android.permission.ACCESS_BACKGROUND_LOCATION")) {
            f.score += 2;
            f.reasons.add("📍 يعرف مكانك حتى وهو مقفول");
        } else if (granted.contains(Manifest.permission.ACCESS_FINE_LOCATION)) {
            f.score += 1;
            f.reasons.add("📍 مسموح له بالموقع");
        }
        if (granted.contains(Manifest.permission.READ_EXTERNAL_STORAGE)
                || granted.contains("android.permission.READ_MEDIA_IMAGES")
                || granted.contains("android.permission.READ_MEDIA_VIDEO")) {
            f.score += 1;
            f.reasons.add("🖼️ يقدر يشوف صورك وملفاتك");
        }
        if (requested(pi, "android.permission.MANAGE_EXTERNAL_STORAGE")) {
            f.score += 1;
            f.reasons.add("🗂️ يطلب الوصول لكل الملفات");
        }
        if (granted.contains(Manifest.permission.READ_CONTACTS)) {
            f.score += 1;
            f.reasons.add("👥 يقرأ جهات الاتصال");
        }
        if (granted.contains(Manifest.permission.READ_CALL_LOG)) {
            f.score += 1;
            f.reasons.add("📞 يقرأ سجل المكالمات");
        }
        // classic banking-trojan / spyware combinations
        if (!system && overlay && (sp.accessibility.contains(pkg) || sms)) {
            f.score += 2;
            f.reasons.add("🔴 نمط تروجان البنوك: يرسم شاشات مزيفة فوق التطبيقات + يقرأ الرسايل أو الشاشة");
        }
        if (!system && sideloaded && requested(pi, "android.permission.REQUEST_INSTALL_PACKAGES")) {
            f.score += 1;
            f.reasons.add("🟠 يقدر يثبّت تطبيقات تانية");
        }
        if (hidden && requested(pi, "android.permission.RECEIVE_BOOT_COMPLETED")) {
            f.score += 1;
            f.reasons.add("🟠 مخفي وبيشتغل لوحده أول ما الموبايل يفتح");
        }
        if (f.score >= 4 && System.currentTimeMillis() - pi.firstInstallTime < 7L * 24 * 3600 * 1000) {
            f.score += 1;
            f.reasons.add("🕒 متثبت خلال آخر 7 أيام");
        }
        return f;
    }

    // ---------------------------------------------------------------- helpers

    @SuppressWarnings("deprecation")
    private static List<PackageInfo> getPackages(PackageManager pm) {
        if (Build.VERSION.SDK_INT >= 33) {
            return pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(packageFlags()));
        }
        return pm.getInstalledPackages(packageFlags());
    }

    @SuppressWarnings("deprecation")
    private static int packageFlags() {
        return PackageManager.GET_PERMISSIONS | (Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES);
    }

    @SuppressWarnings("deprecation")
    private static Signature[] signaturesOf(PackageInfo pi) {
        try {
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                return pi.signingInfo.hasMultipleSigners() ? pi.signingInfo.getApkContentsSigners()
                        : pi.signingInfo.getSigningCertificateHistory();
            }
            return pi.signatures;
        } catch (Exception e) {
            return null;
        }
    }

    private static List<String> certSha1s(PackageInfo pi) {
        List<String> out = new ArrayList<>();
        Signature[] sigs = signaturesOf(pi);
        if (sigs == null) return out;
        for (Signature s : sigs) {
            try {
                byte[] d = MessageDigest.getInstance("SHA-1").digest(s.toByteArray());
                StringBuilder sb = new StringBuilder();
                for (byte b : d) sb.append(String.format(java.util.Locale.ROOT, "%02X", b));
                out.add(sb.toString());
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private static boolean isDebugSigned(PackageInfo pi) {
        Signature[] sigs = signaturesOf(pi);
        if (sigs == null) return false;
        for (Signature s : sigs) {
            try {
                X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(s.toByteArray()));
                String dn = c.getSubjectX500Principal().getName();
                if (dn.contains("CN=Android Debug")) return true;
            } catch (Exception ignored) {
            }
        }
        return false;
    }

    @SuppressWarnings("deprecation")
    private static String installerOf(PackageManager pm, String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo info = pm.getInstallSourceInfo(pkg);
                return info.getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Exception e) {
            return null;
        }
    }

    private static Set<String> grantedPermissions(PackageInfo pi) {
        Set<String> out = new HashSet<>();
        if (pi.requestedPermissions == null || pi.requestedPermissionsFlags == null) return out;
        for (int i = 0; i < pi.requestedPermissions.length && i < pi.requestedPermissionsFlags.length; i++) {
            if ((pi.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                out.add(pi.requestedPermissions[i]);
            }
        }
        return out;
    }

    private static boolean requested(PackageInfo pi, String perm) {
        if (pi.requestedPermissions == null) return false;
        for (String p : pi.requestedPermissions) if (perm.equals(p)) return true;
        return false;
    }

    /** "pkg/cls:pkg2/cls2" → {pkg, pkg2} */
    private static Set<String> pkgsFromSetting(String value) {
        Set<String> out = new HashSet<>();
        if (value == null || value.trim().isEmpty()) return out;
        for (String part : value.split(":")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int slash = p.indexOf('/');
            out.add(slash > 0 ? p.substring(0, slash) : p);
        }
        return out;
    }

    private static boolean isRooted() {
        String[] paths = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
                "/system/app/Superuser.apk", "/data/local/xbin/su", "/data/local/bin/su",
                "/system/sd/xbin/su", "/data/adb/magisk"};
        for (String p : paths) {
            try {
                if (new File(p).exists()) return true;
            } catch (Exception ignored) {
            }
        }
        String tags = Build.TAGS;
        return tags != null && tags.contains("test-keys");
    }
}
