package com.privacyshield.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.EditText;
import android.widget.LinearLayout;

import java.util.List;

/**
 * Link checker. Works three ways:
 *  • Set "درع الخصوصية" as the default browser → every link you tap in WhatsApp, SMS, email,
 *    Facebook… is checked first, then opened in your real browser if it's safe.
 *  • Share a link to the app, or select text → "فحص الرابط".
 *  • Paste a link manually.
 */
public class LinkGuardActivity extends Activity {

    private LinearLayout root;
    private boolean fromBrowserIntent = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTitle("فحص الروابط");
        String url = null;
        Intent i = getIntent();
        if (i != null) {
            if (Intent.ACTION_VIEW.equals(i.getAction()) && i.getData() != null) {
                url = i.getData().toString();
                fromBrowserIntent = true;
            } else if (Intent.ACTION_SEND.equals(i.getAction())) {
                url = UrlAnalyzer.extractUrl(i.getStringExtra(Intent.EXTRA_TEXT));
            } else if (Intent.ACTION_PROCESS_TEXT.equals(i.getAction())) {
                CharSequence t = i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT);
                url = UrlAnalyzer.extractUrl(t == null ? null : t.toString());
            }
        }
        if (url != null) check(url);
        else showInput(null);
    }

    private void showInput(String prefill) {
        root = Ui.page(this);
        root.addView(Ui.text(this, "🔗 افحص أي رابط قبل ما تفتحه", 20, Ui.PRIMARY, true));
        root.addView(Ui.text(this,
                "الصق الرابط اللي وصلك في رسالة أو واتساب، وهنقولك لو فيه فيروس أو تصيّد أو برنامج تجسس.",
                14, Ui.GREY, false));
        root.addView(Ui.space(this, 10));
        EditText et = new EditText(this);
        et.setHint("https://...");
        et.setSingleLine(false);
        et.setMinLines(2);
        et.setTextDirection(android.view.View.TEXT_DIRECTION_LTR);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Ui.CARD_BG);
        bg.setCornerRadius(Ui.dp(this, 10));
        bg.setStroke(Ui.dp(this, 1), Ui.GREY);
        et.setBackground(bg);
        int p = Ui.dp(this, 12);
        et.setPadding(p, p, p, p);
        if (prefill != null) et.setText(prefill);
        else {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            try {
                ClipData clip = cm.getPrimaryClip();
                if (clip != null && clip.getItemCount() > 0 && clip.getItemAt(0).getText() != null) {
                    String u = UrlAnalyzer.extractUrl(clip.getItemAt(0).getText().toString());
                    if (u != null) et.setText(u);
                }
            } catch (Exception ignored) {
            }
        }
        root.addView(et);
        root.addView(Ui.space(this, 10));
        root.addView(Ui.button(this, "🔍 افحص الرابط", Ui.PRIMARY, v -> {
            String u = UrlAnalyzer.extractUrl(et.getText().toString());
            if (u == null && et.getText().toString().trim().length() > 3) u = et.getText().toString().trim();
            if (u != null) check(u);
        }));
        root.addView(Ui.space(this, 8));
        LinearLayout tip = Ui.card(this, Ui.PRIMARY);
        tip.addView(Ui.text(this, "💡 عشان كل رابط يتفحص تلقائيًا", 16, Ui.PRIMARY, true));
        tip.addView(Ui.text(this,
                "اختار \"درع الخصوصية\" كمتصفح افتراضي. أي رابط تضغط عليه في واتساب أو الرسايل هيتفحص الأول، "
                        + "ولو آمن هيفتح في متصفحك العادي فورًا.", 14, Ui.GREY, false));
        tip.addView(Ui.button(this, "اختيار المتصفح الافتراضي", Ui.PRIMARY,
                v -> AppUtils.openSettings(this, android.provider.Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)));
        root.addView(tip);
    }

    private void check(String url) {
        root = Ui.page(this);
        root.addView(Ui.text(this, "⏳ جاري فحص الرابط…", 20, Ui.PRIMARY, true));
        root.addView(Ui.text(this, url, 13, Ui.GREY, false));
        Handler main = new Handler(Looper.getMainLooper());
        Context app = getApplicationContext();
        new Thread(() -> {
            IocDb.get(app);
            UrlAnalyzer.Verdict v = UrlAnalyzer.analyze(url, h -> IocDb.spywareDomain(app, h), true, null);
            if (v.level() != UrlAnalyzer.SAFE) {
                EventLog.add(app, "🔗 رابط " + (v.level() == UrlAnalyzer.DANGEROUS ? "خطير ⚠️" : "مشبوه")
                        + ": " + (v.host != null ? v.host : url));
            }
            main.post(() -> {
                if (isFinishing()) return;
                if (fromBrowserIntent && v.level() == UrlAnalyzer.SAFE) {
                    openInRealBrowser(url);
                    finish();
                } else {
                    showVerdict(url, v);
                }
            });
        }).start();
    }

    private void showVerdict(String url, UrlAnalyzer.Verdict v) {
        root = Ui.page(this);
        int lvl = v.level();
        int color = lvl == UrlAnalyzer.DANGEROUS ? Ui.RED : lvl == UrlAnalyzer.SUSPICIOUS ? Ui.ORANGE : Ui.GREEN;
        String head = lvl == UrlAnalyzer.DANGEROUS ? "⛔ رابط خطير — ما تفتحوش"
                : lvl == UrlAnalyzer.SUSPICIOUS ? "⚠️ رابط مشبوه — خلي بالك" : "✅ الرابط يبدو آمن";
        LinearLayout card = Ui.card(this, color);
        card.addView(Ui.text(this, head, 21, color, true));
        card.addView(Ui.text(this, v.host != null ? v.host : url, 14, Ui.GREY, false));
        StringBuilder sb = new StringBuilder();
        for (String r : v.reasons) sb.append("• ").append(r).append('\n');
        if (v.reasons.isEmpty()) sb.append("• مفيش أي علامة خطر معروفة.\n");
        sb.append(v.onlineChecked ? "• ✔️ اتفحص في قواعد بيانات التهديدات العالمية (أونلاين)"
                : "• ⚠️ ما قدرناش نفحصه أونلاين (مفيش إنترنت) — الفحص هنا محلي فقط");
        card.addView(Ui.text(this, sb.toString(), 14, Ui.GREY, false));
        root.addView(card);

        if (lvl == UrlAnalyzer.DANGEROUS) {
            root.addView(Ui.text(this,
                    "ما تدخلش أي باسوورد أو كود تحقق أو بيانات بنك. لو الرابط جالك من حد، ممكن يكون حسابه اتسرق.",
                    14, Ui.RED, false));
            root.addView(Ui.space(this, 8));
        }
        root.addView(Ui.button(this, "رجوع (الأمان أولًا)", Ui.GREEN, v2 -> finish()));
        root.addView(Ui.button(this, lvl == UrlAnalyzer.SAFE ? "فتح الرابط" : "فتح على مسؤوليتي",
                lvl == UrlAnalyzer.SAFE ? Ui.PRIMARY : Ui.GREY, v2 -> {
                    openInRealBrowser(url);
                    finish();
                }));
        root.addView(Ui.button(this, "فحص رابط تاني", Ui.PRIMARY, v2 -> showInput("")));
    }

    /** Opens the link in a real browser (never in this app, so no loop). */
    private void openInRealBrowser(String url) {
        Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE);
        PackageManager pm = getPackageManager();
        List<ResolveInfo> list = pm.queryIntentActivities(
                new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE),
                PackageManager.MATCH_ALL);
        String chosen = null;
        for (ResolveInfo ri : list) {
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName())) continue;
            if (pkg.equals("com.android.chrome")) {
                chosen = pkg;
                break;
            }
            if (chosen == null) chosen = pkg;
        }
        if (chosen == null) {
            root.addView(Ui.text(this, "مفيش متصفح على الجهاز.", 14, Color.RED, false));
            return;
        }
        view.setPackage(chosen);
        view.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        AppUtils.safeStart(this, view);
    }
}
