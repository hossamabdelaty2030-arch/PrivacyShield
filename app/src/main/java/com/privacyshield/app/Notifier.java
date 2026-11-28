package com.privacyshield.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

/** All notifications in one place. */
public final class Notifier {

    public static final String CH_STATUS = "status";
    public static final String CH_ALERT = "alerts";
    private static int nextId = 1000;

    private Notifier() {}

    public static void createChannels(Context ctx) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = ctx.getSystemService(NotificationManager.class);
        NotificationChannel status = new NotificationChannel(CH_STATUS, "حالة الحماية",
                NotificationManager.IMPORTANCE_LOW);
        status.setDescription("إشعار ثابت يوضح أن الحماية شغالة");
        NotificationChannel alerts = new NotificationChannel(CH_ALERT, "تنبيهات الحماية",
                NotificationManager.IMPORTANCE_HIGH);
        alerts.setDescription("الكاميرا، الميكروفون، المواقع الضارة، والتطبيقات الخطيرة");
        alerts.enableVibration(true);
        nm.createNotificationChannel(status);
        nm.createNotificationChannel(alerts);
    }

    @SuppressWarnings("deprecation")
    public static Notification.Builder builder(Context ctx, String channel) {
        if (Build.VERSION.SDK_INT >= 26) return new Notification.Builder(ctx, channel);
        Notification.Builder b = new Notification.Builder(ctx);
        b.setPriority(CH_ALERT.equals(channel) ? Notification.PRIORITY_HIGH : Notification.PRIORITY_LOW);
        return b;
    }

    public static PendingIntent open(Context ctx, Class<?> cls) {
        Intent i = new Intent(ctx, cls).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        return PendingIntent.getActivity(ctx, cls.getName().hashCode(), i,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    public static void alert(Context ctx, String title, String text, Class<?> openOnTap) {
        createChannels(ctx);
        Notification n = builder(ctx, CH_ALERT)
                .setSmallIcon(R.drawable.ic_notify)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setAutoCancel(true)
                .setContentIntent(open(ctx, openOnTap))
                .build();
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        try {
            synchronized (Notifier.class) {
                nm.notify(nextId++, n);
            }
        } catch (SecurityException ignored) {
            // notification permission not granted; the event is still in the log
        }
    }
}
