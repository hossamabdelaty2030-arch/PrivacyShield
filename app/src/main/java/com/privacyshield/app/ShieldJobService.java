package com.privacyshield.app;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

/**
 * Runs once a day by itself (even if you never open the app):
 *   1. downloads the newest spyware database,
 *   2. scans the whole phone,
 *   3. alerts you if anything dangerous appeared,
 *   4. restarts the camera/mic monitor if the system killed it.
 */
public class ShieldJobService extends JobService {

    private static final int JOB_ID = 4242;

    public static void schedule(Context ctx) {
        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js == null) return;
        if (js.getPendingJob(JOB_ID) != null) return;
        JobInfo job = new JobInfo.Builder(JOB_ID, new ComponentName(ctx, ShieldJobService.class))
                .setPeriodic(24L * 60 * 60 * 1000)
                .setPersisted(true)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .build();
        try {
            js.schedule(job);
        } catch (Exception ignored) {
        }
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        final Context app = getApplicationContext();
        new Thread(() -> {
            try {
                boolean updated = IocDb.update(app);
                Scanner.Result r = Scanner.run(app);
                int high = 0, medium = 0, dev = 0;
                Scanner.AppFinding worst = null;
                for (Scanner.AppFinding f : r.apps) {
                    if (f.level() == Scanner.RISK_HIGH) {
                        high++;
                        if (worst == null) worst = f;
                    } else if (f.level() == Scanner.RISK_MEDIUM) medium++;
                }
                for (Scanner.DeviceCheck c : r.device) if (!c.ok) dev++;
                int previousHigh = Prefs.lastHigh(app);
                Prefs.saveScan(app, high, medium, dev);
                EventLog.add(app, "🔄 فحص تلقائي يومي: " + r.scannedApps + " تطبيق، خطورة عالية: " + high
                        + (updated ? " (تم تحديث قاعدة بيانات التهديدات)" : ""));
                if (high > 0 && (high > previousHigh || worst.score >= 20)) {
                    Notifier.alert(app, "⛔ الفحص التلقائي لقى " + high + " تطبيق خطير",
                            "أخطرهم: " + worst.label + ". افتح التطبيق وراجعهم.", ScanActivity.class);
                }
                if (Prefs.isMonitorEnabled(app)) {
                    try {
                        MonitorService.start(app);
                    } catch (Exception ignored) {
                        // Android may refuse a background start; the boot receiver / app open will restart it
                    }
                }
            } finally {
                jobFinished(params, false);
            }
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
