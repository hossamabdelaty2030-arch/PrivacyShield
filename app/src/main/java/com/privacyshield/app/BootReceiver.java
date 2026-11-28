package com.privacyshield.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/** Restarts every protection layer automatically after the phone reboots or the app updates. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        ShieldJobService.schedule(context);
        if (Prefs.isMonitorEnabled(context)) {
            try {
                MonitorService.start(context);
            } catch (Exception ignored) {
            }
        }
        if (Prefs.isWebShieldEnabled(context)) {
            try {
                if (VpnService.prepare(context) == null) WebShieldVpn.start(context);
            } catch (Exception ignored) {
            }
        }
    }
}
