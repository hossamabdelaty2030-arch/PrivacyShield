package com.privacyshield.app;

import android.app.Notification;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.media.AudioManager;
import android.media.AudioRecordingConfiguration;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.PowerManager;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs in the background and watches the camera and microphone.
 * Android tells every app when a camera becomes busy (opened by any app) and when audio
 * recording starts, so this service can alert you even when the spying app hides itself.
 */
public class MonitorService extends Service {

    private static final int ID_STATUS = 1;

    private HandlerThread thread;
    private Handler handler;
    private CameraManager cameraManager;
    private AudioManager audioManager;
    private final Map<String, Long> cameraStart = new HashMap<>();
    private boolean micActive = false;
    private boolean registered = false;
    private long micStart = 0;

    public static void start(Context ctx) {
        Intent i = new Intent(ctx, MonitorService.class);
        if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i);
        else ctx.startService(i);
    }

    public static void stop(Context ctx) {
        ctx.stopService(new Intent(ctx, MonitorService.class));
    }

    // ---------------------------------------------------------------- camera

    private final CameraManager.AvailabilityCallback cameraCallback = new CameraManager.AvailabilityCallback() {
        @Override
        public void onCameraUnavailable(String cameraId) {
            // Another app has opened this camera.
            cameraStart.put(cameraId, System.currentTimeMillis());
            String which = cameraName(cameraId);
            Context ctx = MonitorService.this;
            String fg = AppUtils.lastForegroundPackage(ctx);
            String fgLabel = AppUtils.labelOf(ctx, fg);
            boolean screenOff = !isScreenOn();
            boolean background = fg != null && (AppUtils.isLauncher(ctx, fg) || ctx.getPackageName().equals(fg));

            String title;
            StringBuilder body = new StringBuilder();
            if (screenOff) {
                title = "⚠️ خطر: تم تشغيل " + which + " والشاشة مقفولة!";
                body.append("لا يوجد سبب طبيعي لتشغيل الكاميرا والشاشة مقفولة. افحص الجهاز فورًا.");
            } else if (background) {
                title = "⚠️ تم تشغيل " + which + " من تطبيق في الخلفية";
                body.append("لم يكن هناك تطبيق كاميرا ظاهر على الشاشة. افتح \"فحص الجهاز\".");
            } else {
                title = "📷 تم تشغيل " + which + " الآن";
                if (fgLabel != null) body.append("التطبيق الظاهر على الشاشة: ").append(fgLabel)
                        .append(". لو مش انت اللي شغلتها، افحص الجهاز.");
                else body.append("لو مش انت اللي شغلتها، افتح التطبيق واعمل فحص للجهاز.");
            }
            String logLine = "تشغيل " + which
                    + (fgLabel != null ? " — التطبيق الظاهر: " + fgLabel : "")
                    + (screenOff ? " — الشاشة مقفولة ⚠️" : "")
                    + (background && !screenOff ? " — من الخلفية ⚠️" : "");
            EventLog.add(ctx, logLine);
            alert(title, body.toString());
        }

        @Override
        public void onCameraAvailable(String cameraId) {
            Long started = cameraStart.remove(cameraId);
            if (started != null) {
                long secs = (System.currentTimeMillis() - started) / 1000;
                EventLog.add(MonitorService.this, "إيقاف " + cameraName(cameraId) + " بعد " + secs + " ثانية");
            }
        }
    };

    private String cameraName(String id) {
        try {
            Integer facing = cameraManager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING);
            if (facing != null) {
                if (facing == CameraCharacteristics.LENS_FACING_FRONT) return "الكاميرا الأمامية";
                if (facing == CameraCharacteristics.LENS_FACING_BACK) return "الكاميرا الخلفية";
            }
        } catch (Exception ignored) {
        }
        return "الكاميرا (" + id + ")";
    }

    // ---------------------------------------------------------------- microphone

    private AudioManager.AudioRecordingCallback micCallback;

    private void registerMic() {
        if (Build.VERSION.SDK_INT < 24) return;
        micCallback = new AudioManager.AudioRecordingCallback() {
            @Override
            public void onRecordingConfigChanged(List<AudioRecordingConfiguration> configs) {
                boolean nowActive = configs != null && !configs.isEmpty();
                Context ctx = MonitorService.this;
                if (nowActive && !micActive) {
                    micActive = true;
                    micStart = System.currentTimeMillis();
                    int mode = audioManager.getMode();
                    boolean inCall = mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION;
                    String fgLabel = AppUtils.labelOf(ctx, AppUtils.lastForegroundPackage(ctx));
                    boolean screenOff = !isScreenOn();
                    String line = "تشغيل الميكروفون"
                            + (inCall ? " — أثناء مكالمة" : "")
                            + (fgLabel != null ? " — التطبيق الظاهر: " + fgLabel : "")
                            + (screenOff && !inCall ? " — الشاشة مقفولة ⚠️" : "");
                    EventLog.add(ctx, line);
                    if (!inCall) {
                        if (screenOff) {
                            alert("⚠️ الميكروفون يسجل والشاشة مقفولة!", "ممكن يكون تطبيق تجسس. افتح \"فحص الجهاز\".");
                        } else {
                            alert("🎙️ تم تشغيل الميكروفون الآن",
                                    (fgLabel != null ? "التطبيق الظاهر: " + fgLabel + ". " : "")
                                            + "لو مش انت، افحص الجهاز.");
                        }
                    }
                } else if (!nowActive && micActive) {
                    micActive = false;
                    long secs = (System.currentTimeMillis() - micStart) / 1000;
                    EventLog.add(ctx, "إيقاف الميكروفون بعد " + secs + " ثانية");
                }
            }
        };
        audioManager.registerAudioRecordingCallback(micCallback, handler);
    }

    // ---------------------------------------------------------------- lifecycle

    @Override
    public void onCreate() {
        super.onCreate();
        createChannels(this);
        thread = new HandlerThread("shield-monitor");
        thread.start();
        handler = new Handler(thread.getLooper());
        cameraManager = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
        audioManager = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Notification n = buildStatusNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(ID_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(ID_STATUS, n);
        }
        if (!registered) {
            registered = true;
            try {
                cameraManager.registerAvailabilityCallback(cameraCallback, handler);
            } catch (Exception ignored) {
            }
            try {
                registerMic();
            } catch (Exception ignored) {
            }
            try {
                registerInstallReceiver();
            } catch (Exception ignored) {
            }
            EventLog.add(this, "بدء المراقبة ✅");
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        try {
            cameraManager.unregisterAvailabilityCallback(cameraCallback);
        } catch (Exception ignored) {
        }
        try {
            if (micCallback != null && Build.VERSION.SDK_INT >= 24) {
                audioManager.unregisterAudioRecordingCallback(micCallback);
            }
        } catch (Exception ignored) {
        }
        try {
            if (registered) unregisterReceiver(installReceiver);
        } catch (Exception ignored) {
        }
        micCallback = null;
        registered = false;
        if (thread != null) thread.quitSafely();
        EventLog.add(this, "إيقاف المراقبة");
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    // ---------------------------------------------------------------- helpers

    private boolean isScreenOn() {
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        return pm == null || pm.isInteractive();
    }

    public static void createChannels(Context ctx) {
        Notifier.createChannels(ctx);
    }

    private Notification buildStatusNotification() {
        return Notifier.builder(this, Notifier.CH_STATUS)
                .setSmallIcon(R.drawable.ic_notify)
                .setContentTitle("🛡️ درع الخصوصية يحميك")
                .setContentText("الكاميرا • الميكروفون • التطبيقات الجديدة")
                .setOngoing(true)
                .setContentIntent(Notifier.open(this, MainActivity.class))
                .build();
    }

    private void alert(String title, String text) {
        Notifier.alert(this, title, text, LogActivity.class);
    }

    // ---------------------------------------------------------------- new apps (real-time scan)

    private final BroadcastReceiver installReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent.getData() == null) return;
            // fires for new installs and for updates (updates can add spyware behaviour too)
            final String pkg = intent.getData().getSchemeSpecificPart();
            final Context app = getApplicationContext();
            new Thread(() -> {
                Scanner.AppFinding f = Scanner.scanSingle(app, pkg);
                if (f == null) return;
                int lvl = f.level();
                String reasons = f.reasons.isEmpty() ? "" : f.reasons.get(0);
                if (lvl == Scanner.RISK_HIGH) {
                    EventLog.add(app, "🆕 تطبيق جديد خطير: " + f.label + " ⚠️");
                    Notifier.alert(app, "⛔ التطبيق اللي اتثبت دلوقتي خطير: " + f.label,
                            reasons + "\nافتح \"فحص الجهاز\" واحذفه لو مش انت اللي ثبّته.", ScanActivity.class);
                } else if (lvl == Scanner.RISK_MEDIUM) {
                    EventLog.add(app, "🆕 تطبيق جديد محتاج مراجعة: " + f.label);
                    Notifier.alert(app, "⚠️ راجع التطبيق الجديد: " + f.label, reasons, ScanActivity.class);
                } else {
                    EventLog.add(app, "🆕 تم فحص تطبيق جديد: " + f.label + " ✅");
                }
            }).start();
        }
    };

    private void registerInstallReceiver() {
        IntentFilter f = new IntentFilter();
        f.addAction(Intent.ACTION_PACKAGE_ADDED);
        f.addDataScheme("package");
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installReceiver, f, Context.RECEIVER_EXPORTED);
        } else {
            registerReceiver(installReceiver, f);
        }
    }
}
