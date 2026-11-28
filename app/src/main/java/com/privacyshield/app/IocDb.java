package com.privacyshield.app;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Database of known spyware (package names, signing certificates, spy servers).
 * Ships inside the app and refreshes itself from the public Echap project once a day.
 */
public final class IocDb {

    private static final String UPDATE_URL =
            "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml";
    private static final String FILE = "ioc.yaml";

    private static volatile IocParser.Data data;

    private IocDb() {}

    public static IocParser.Data get(Context ctx) {
        IocParser.Data d = data;
        if (d != null) return d;
        synchronized (IocDb.class) {
            if (data != null) return data;
            File f = new File(ctx.getFilesDir(), FILE);
            if (f.exists()) {
                try (InputStream in = new FileInputStream(f)) {
                    IocParser.Data p = IocParser.parse(readAll(in));
                    if (p.looksValid()) data = p;
                } catch (Exception ignored) {
                }
            }
            if (data == null) {
                try (InputStream in = ctx.getAssets().open(FILE)) {
                    data = IocParser.parse(readAll(in));
                } catch (Exception e) {
                    data = new IocParser.Data();
                }
            }
            return data;
        }
    }

    public static String spywareDomain(Context ctx, String host) {
        return IocParser.matchDomain(get(ctx).domains, host);
    }

    /** Downloads the newest database. Returns true if it was updated. Call off the main thread. */
    public static boolean update(Context ctx) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(UPDATE_URL).openConnection();
            c.setConnectTimeout(15000);
            c.setReadTimeout(30000);
            if (c.getResponseCode() != 200) return false;
            String yaml;
            try (InputStream in = c.getInputStream()) {
                yaml = readAll(in);
            }
            IocParser.Data p = IocParser.parse(yaml);
            if (!p.looksValid()) return false;
            File tmp = new File(ctx.getFilesDir(), FILE + ".tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(yaml.getBytes(StandardCharsets.UTF_8));
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.renameTo(new File(ctx.getFilesDir(), FILE));
            data = p;
            Prefs.setDbUpdated(ctx, System.currentTimeMillis(), p.families);
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static String readAll(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        while ((n = in.read(buf)) > 0) {
            bo.write(buf, 0, n);
            if (bo.size() > 8 * 1024 * 1024) throw new java.io.IOException("too big");
        }
        return new String(bo.toByteArray(), StandardCharsets.UTF_8);
    }
}
