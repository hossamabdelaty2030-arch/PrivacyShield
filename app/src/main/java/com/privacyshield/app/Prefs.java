package com.privacyshield.app;

import android.content.Context;
import android.content.SharedPreferences;

public final class Prefs {
    private static final String NAME = "shield_prefs";

    private Prefs() {}

    private static SharedPreferences sp(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE);
    }

    // camera / mic / new-app monitor
    public static boolean isMonitorEnabled(Context c) {
        return sp(c).getBoolean("monitor_enabled", false);
    }

    public static void setMonitorEnabled(Context c, boolean on) {
        sp(c).edit().putBoolean("monitor_enabled", on).apply();
    }

    // web shield (DNS VPN)
    public static boolean isWebShieldEnabled(Context c) {
        return sp(c).getBoolean("webshield_enabled", false);
    }

    public static void setWebShieldEnabled(Context c, boolean on) {
        sp(c).edit().putBoolean("webshield_enabled", on).apply();
    }

    public static boolean isFirstRun(Context c) {
        return sp(c).getBoolean("first_run", true);
    }

    public static void setFirstRunDone(Context c) {
        sp(c).edit().putBoolean("first_run", false).apply();
    }

    // last scan summary
    public static void saveScan(Context c, int high, int medium, int deviceIssues) {
        sp(c).edit().putLong("scan_time", System.currentTimeMillis())
                .putInt("scan_high", high).putInt("scan_medium", medium)
                .putInt("scan_device", deviceIssues).apply();
    }

    public static long lastScanTime(Context c) {
        return sp(c).getLong("scan_time", 0);
    }

    public static int lastHigh(Context c) {
        return sp(c).getInt("scan_high", 0);
    }

    public static int lastMedium(Context c) {
        return sp(c).getInt("scan_medium", 0);
    }

    public static int lastDeviceIssues(Context c) {
        return sp(c).getInt("scan_device", 0);
    }

    // threat database
    public static void setDbUpdated(Context c, long when, int families) {
        sp(c).edit().putLong("db_time", when).putInt("db_families", families).apply();
    }

    public static long dbUpdated(Context c) {
        return sp(c).getLong("db_time", 0);
    }

    // counters
    public static void incBlocked(Context c) {
        sp(c).edit().putInt("blocked_count", blockedCount(c) + 1).apply();
    }

    public static int blockedCount(Context c) {
        return sp(c).getInt("blocked_count", 0);
    }
}
