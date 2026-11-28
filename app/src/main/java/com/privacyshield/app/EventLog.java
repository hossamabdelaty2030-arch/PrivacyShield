package com.privacyshield.app;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Local event log (camera / microphone use). Stored only inside the app's private
 * storage on the phone; the app has no internet permission, so it is never sent anywhere.
 */
public final class EventLog {

    private static final String FILE_NAME = "events.log";
    private static final int MAX_LINES = 500;

    private EventLog() {}

    public static synchronized void add(Context ctx, String message) {
        String stamp = new SimpleDateFormat("yyyy-MM-dd  HH:mm:ss", Locale.US).format(new Date());
        String line = stamp + "  |  " + message.replace('\n', ' ') + "\n";
        try (FileOutputStream out = ctx.openFileOutput(FILE_NAME, Context.MODE_APPEND)) {
            out.write(line.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }
        trimIfNeeded(ctx);
    }

    /** Newest first. */
    public static synchronized List<String> read(Context ctx) {
        List<String> lines = new ArrayList<>();
        File f = new File(ctx.getFilesDir(), FILE_NAME);
        if (!f.exists()) return lines;
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String l;
            while ((l = r.readLine()) != null) {
                if (!l.trim().isEmpty()) lines.add(l);
            }
        } catch (Exception ignored) {
        }
        Collections.reverse(lines);
        return lines;
    }

    public static synchronized void clear(Context ctx) {
        File f = new File(ctx.getFilesDir(), FILE_NAME);
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    private static void trimIfNeeded(Context ctx) {
        List<String> newestFirst = read(ctx);
        if (newestFirst.size() <= MAX_LINES) return;
        List<String> keep = new ArrayList<>(newestFirst.subList(0, MAX_LINES));
        Collections.reverse(keep);
        StringBuilder sb = new StringBuilder();
        for (String s : keep) sb.append(s).append('\n');
        try (FileOutputStream out = ctx.openFileOutput(FILE_NAME, Context.MODE_PRIVATE)) {
            out.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }
    }
}
