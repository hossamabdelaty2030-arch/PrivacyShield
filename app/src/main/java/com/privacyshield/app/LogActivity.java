package com.privacyshield.app;

import android.app.Activity;
import android.os.Bundle;
import android.widget.LinearLayout;

import java.util.List;

public class LogActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setTitle("سجل الحماية");
    }

    @Override
    protected void onResume() {
        super.onResume();
        render();
    }

    private void render() {
        LinearLayout root = Ui.page(this);
        root.addView(Ui.text(this, "📋 سجل الحماية: الكاميرا، الميكروفون، المواقع المحظورة، والتطبيقات الجديدة", 18, Ui.PRIMARY, true));
        root.addView(Ui.text(this,
                "العلامة ⚠️ معناها خطر: كاميرا اشتغلت والشاشة مقفولة، أو موقع ضار اتمنع، أو تطبيق خطير اتثبت.",
                13, Ui.GREY, false));
        root.addView(Ui.space(this, 10));

        List<String> lines = EventLog.read(this);
        if (lines.isEmpty()) {
            root.addView(Ui.text(this, "السجل فاضي. شغّل المراقبة من الشاشة الرئيسية.", 15, Ui.GREY, false));
        }
        for (String l : lines) {
            boolean warn = l.contains("⚠️");
            LinearLayout card = Ui.card(this, warn ? Ui.RED : Ui.CARD_BG);
            card.addView(Ui.text(this, l, 14, warn ? Ui.RED : Ui.GREY, warn));
            root.addView(card);
        }
        if (!lines.isEmpty()) {
            root.addView(Ui.button(this, "مسح السجل", Ui.GREY, v -> {
                EventLog.clear(this);
                render();
            }));
        }
    }
}
