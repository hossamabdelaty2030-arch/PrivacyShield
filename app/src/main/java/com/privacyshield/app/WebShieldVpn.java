package com.privacyshield.app;

import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * "درع التصفح" — a local, on-phone VPN that only handles DNS (website name lookups).
 * Every site name any app or browser tries to reach is checked:
 *   • against the known-spyware server list (blocked here), and
 *   • by Quad9, which blocks malware / phishing / spyware domains from 20+ threat feeds in real time.
 * Blocked sites simply fail to open, so a malicious link can't load and spyware can't phone home.
 * Normal traffic does NOT pass through this VPN (only DNS), so speed is unaffected.
 */
public class WebShieldVpn extends VpnService implements Runnable {

    public static final String ACTION_STOP = "com.privacyshield.app.STOP_VPN";
    private static final String VPN_ADDR = "10.111.222.2";
    private static final String DNS_ADDR = "10.111.222.1";

    public static volatile boolean running = false;

    private ParcelFileDescriptor tun;
    private Thread reader;
    private ExecutorService pool;
    private FileOutputStream out;
    private final Object writeLock = new Object();
    private final Map<String, Long> recentAlerts = new ConcurrentHashMap<>();
    private final Map<String, Long> recentChecks = new ConcurrentHashMap<>();

    public static void start(Context ctx) {
        ctx.startService(new Intent(ctx, WebShieldVpn.class));
    }

    public static void stop(Context ctx) {
        ctx.startService(new Intent(ctx, WebShieldVpn.class).setAction(ACTION_STOP));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (tun == null) {
            try {
                Builder b = new Builder()
                        .setSession("درع الخصوصية — حماية التصفح")
                        .addAddress(VPN_ADDR, 32)
                        .addDnsServer(DNS_ADDR)
                        .addRoute(DNS_ADDR, 32)
                        .setBlocking(true)
                        .setConfigureIntent(Notifier.open(this, MainActivity.class));
                if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
                tun = b.establish();
            } catch (Exception e) {
                tun = null;
            }
            if (tun == null) { // permission not granted
                stopSelf();
                return START_NOT_STICKY;
            }
            IocDb.get(this); // load spyware list
            out = new FileOutputStream(tun.getFileDescriptor());
            pool = Executors.newFixedThreadPool(6);
            running = true;
            reader = new Thread(this, "webshield");
            reader.start();
            EventLog.add(this, "🌐 تشغيل درع التصفح");
        }
        return START_STICKY;
    }

    @Override
    public void run() {
        byte[] buf = new byte[32767];
        try (FileInputStream in = new FileInputStream(tun.getFileDescriptor())) {
            while (running) {
                int n = in.read(buf);
                if (n <= 0) continue;
                IpPacket pkt = IpPacket.parseDnsQuery(buf, n);
                if (pkt == null) continue;
                pool.execute(() -> handle(pkt));
            }
        } catch (Exception ignored) {
            // tun closed
        }
    }

    private final DnsMsg.SocketProtector protector = s -> protect(s);

    private void handle(IpPacket pkt) {
        byte[] query = pkt.payload;
        String name = DnsMsg.questionName(query);
        int qtype = DnsMsg.questionType(query);
        byte[] answer;

        String spy = name == null ? null : IocDb.spywareDomain(this, name);
        if (spy != null) {
            answer = DnsMsg.nxdomain(query);
            blocked(name, "سيرفر برنامج تجسس معروف (" + spy + ")");
        } else {
            answer = DnsMsg.exchange(DnsMsg.QUAD9_FILTERED, query, 4000, protector);
            if (answer == null) answer = DnsMsg.exchange(DnsMsg.QUAD9_FILTERED_2, query, 4000, protector);
            if (answer != null && name != null && DnsMsg.rcode(answer) == DnsMsg.RCODE_NXDOMAIN
                    && (qtype == 1 || qtype == 28)) {
                final String n = name;
                try {
                    pool.execute(() -> confirmThreat(n));
                } catch (Exception ignored) {
                }
            }
        }
        if (answer == null) return;
        byte[] reply = pkt.reply(answer);
        synchronized (writeLock) {
            try {
                if (out != null) out.write(reply);
            } catch (Exception ignored) {
            }
        }
    }

    /** Quad9 said "doesn't exist": check if that's because it is on a threat list. */
    private void confirmThreat(String name) {
        long now = System.currentTimeMillis();
        Long last = recentChecks.get(name);
        if (last != null && now - last < 10 * 60 * 1000L) return;
        recentChecks.put(name, now);
        DnsMsg.Reply open = DnsMsg.lookup(DnsMsg.QUAD9_UNFILTERED, name, 1, protector);
        if (open != null && open.rcode == DnsMsg.RCODE_OK) {
            blocked(name, "مسجّل كموقع ضار في قواعد بيانات التهديدات");
        }
    }

    private void blocked(String domain, String why) {
        long now = System.currentTimeMillis();
        Long last = recentAlerts.get(domain);
        if (last != null && now - last < 10 * 60 * 1000L) return;
        recentAlerts.put(domain, now);
        Prefs.incBlocked(this);
        EventLog.add(this, "🚫 حظر موقع خطير: " + domain + " — " + why + " ⚠️");
        Notifier.alert(this, "🚫 تم منع موقع خطير", domain + "\n" + why
                + "\nلو فتحت رابط من رسالة، ما تكملش وامسح الرسالة.", LogActivity.class);
    }

    private void shutdown() {
        boolean was = running;
        running = false;
        try {
            if (tun != null) tun.close();
        } catch (Exception ignored) {
        }
        tun = null;
        out = null;
        if (pool != null) pool.shutdownNow();
        pool = null;
        if (was) EventLog.add(this, "إيقاف درع التصفح");
    }

    @Override
    public void onRevoke() {
        // user turned the VPN off from system settings, or another VPN app took over
        Prefs.setWebShieldEnabled(this, false);
        shutdown();
        Notifier.alert(this, "⚠️ درع التصفح اتقفل", "افتح التطبيق وشغّله تاني عشان تفضل محمي من المواقع الضارة.",
                MainActivity.class);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        shutdown();
        super.onDestroy();
    }
}
