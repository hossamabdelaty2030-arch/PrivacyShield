package com.privacyshield.app;

import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Judges a link before you open it. Pure Java (testable off-device).
 * Three layers:
 *  1. Known spyware sites (Echap database).
 *  2. Live threat intelligence from Quad9 (malware / phishing feeds, updated continuously).
 *  3. Phishing tricks that work even on brand-new sites nobody has reported yet:
 *     fake brand names, look-alike letters, hidden destinations, direct APK downloads, etc.
 */
public final class UrlAnalyzer {

    public static final int SAFE = 0, SUSPICIOUS = 1, DANGEROUS = 2;

    public interface SpyDomainLookup {
        String spywareNameFor(String host);
    }

    public static final class Verdict {
        public String url, host;
        public int score = 0;
        public final List<String> reasons = new ArrayList<>();
        public boolean onlineChecked = false;

        public int level() {
            if (score >= 6) return DANGEROUS;
            if (score >= 3) return SUSPICIOUS;
            return SAFE;
        }

        void add(int pts, String why) {
            score += pts;
            reasons.add(why);
        }
    }

    private static final Pattern URL_IN_TEXT = Pattern.compile(
            "(?i)\\b((?:https?://|www\\.)[^\\s<>\"']+|[a-z0-9.-]+\\.[a-z]{2,}/[^\\s<>\"']*)");

    private static final Set<String> SHORTENERS = new HashSet<>(Arrays.asList(
            "bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "tiny.cc", "ow.ly",
            "s.id", "rebrand.ly", "t.ly", "v.gd", "shorte.st", "adf.ly", "bit.do", "goo.su", "clck.ru"));

    private static final Set<String> RISKY_TLDS = new HashSet<>(Arrays.asList(
            "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "loan",
            "rest", "cam", "icu", "sbs", "cfd", "buzz", "lol", "monster", "quest", "bond", "cyou", "beauty"));

    private static final Set<String> SECOND_LEVEL = new HashSet<>(Arrays.asList(
            "com", "net", "org", "gov", "edu", "co", "ac", "sch", "mil", "gob", "ne", "or"));

    private static final String[] BAIT_WORDS = {"login", "signin", "verify", "verification", "account",
            "update", "secure", "wallet", "gift", "prize", "free", "bonus", "reward", "otp", "password",
            "confirm", "unlock", "suspend"};

    /** brand → its official registrable domains. */
    private static final Map<String, Set<String>> BRANDS = new HashMap<>();

    static {
        brand("facebook", "facebook.com", "fb.com", "fb.me", "facebook.net", "fbcdn.net");
        brand("instagram", "instagram.com", "cdninstagram.com");
        brand("whatsapp", "whatsapp.com", "whatsapp.net", "wa.me");
        brand("google", "google.com", "google.com.eg", "google.com.sa", "goo.gl", "g.co");
        brand("gmail", "gmail.com", "google.com");
        brand("youtube", "youtube.com", "youtu.be");
        brand("paypal", "paypal.com", "paypal.me");
        brand("apple", "apple.com");
        brand("icloud", "icloud.com", "apple.com");
        brand("microsoft", "microsoft.com", "live.com", "office.com");
        brand("outlook", "outlook.com", "live.com", "office.com");
        brand("netflix", "netflix.com");
        brand("amazon", "amazon.com", "amazon.eg", "amazon.sa", "amazon.ae");
        brand("binance", "binance.com");
        brand("telegram", "telegram.org", "t.me");
        brand("tiktok", "tiktok.com");
        brand("snapchat", "snapchat.com");
        brand("vodafone", "vodafone.com.eg", "vodafone.com");
        brand("fawry", "fawry.com");
        brand("instapay", "instapay.eg", "ipn.eg");
    }

    private static void brand(String name, String... official) {
        BRANDS.put(name, new HashSet<>(Arrays.asList(official)));
    }

    private UrlAnalyzer() {}

    /** Finds the first link inside any text (a message, a shared post…). */
    public static String extractUrl(String text) {
        if (text == null) return null;
        Matcher m = URL_IN_TEXT.matcher(text);
        if (!m.find()) return null;
        String u = m.group(1);
        while (u.endsWith(".") || u.endsWith(",") || u.endsWith(")") || u.endsWith("؟") || u.endsWith("،")) {
            u = u.substring(0, u.length() - 1);
        }
        if (!u.toLowerCase(Locale.ROOT).startsWith("http")) u = "https://" + u;
        return u;
    }

    public static String registrable(String host) {
        String[] p = host.split("\\.");
        if (p.length <= 2) return host;
        String tld = p[p.length - 1], sld = p[p.length - 2];
        if (tld.length() == 2 && SECOND_LEVEL.contains(sld)) {
            return p[p.length - 3] + "." + sld + "." + tld;
        }
        return sld + "." + tld;
    }

    private static String deLeet(String s) {
        return s.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('5', 's')
                .replace('4', 'a').replace("rn", "m").replace("vv", "w");
    }

    /**
     * @param online   run the live Quad9 reputation check (needs network; call off the UI thread)
     */
    public static Verdict analyze(String rawUrl, SpyDomainLookup spy, boolean online, DnsMsg.SocketProtector protector) {
        Verdict v = new Verdict();
        v.url = rawUrl == null ? "" : rawUrl.trim();
        String url = v.url;
        if (!url.toLowerCase(Locale.ROOT).matches("^[a-z][a-z0-9+.-]*://.*")) url = "https://" + url;

        URI uri;
        try {
            uri = new URI(url.replace(" ", "%20"));
        } catch (Exception e) {
            v.add(3, "🟠 الرابط مكتوب بشكل غير طبيعي");
            return v;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost();
        String rawAuthority = uri.getRawAuthority() == null ? "" : uri.getRawAuthority();
        if (host == null) {
            v.add(3, "🟠 مش قادر أحدد الموقع اللي الرابط رايح له");
            return v;
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        v.host = host;
        String path = (uri.getRawPath() == null ? "" : uri.getRawPath()) + "?" + (uri.getRawQuery() == null ? "" : uri.getRawQuery());
        String pathLower = path.toLowerCase(Locale.ROOT);

        // ---- 1. known spyware sites
        String spyName = spy == null ? null : spy.spywareNameFor(host);
        if (spyName != null) v.add(10, "🔴 موقع تابع لبرنامج تجسس معروف (" + spyName + ")");

        // ---- 3. tricks (checked before the network call so they always work offline)
        if (rawAuthority.contains("@")) v.add(6, "🔴 الرابط فيه علامة @ لإخفاء الموقع الحقيقي");
        boolean ipHost = host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$") || host.contains(":");
        if (ipHost) v.add(3, "🟠 الرابط رقم IP بدل اسم موقع (أسلوب شائع في المواقع الخبيثة)");
        if (host.startsWith("xn--") || host.contains(".xn--")) {
            if (isHomograph(host)) v.add(6, "🔴 اسم الموقع مكتوب بحروف شبيهة (خدعة لتقليد مواقع مشهورة)");
        }
        if (!ipHost) {
            String reg = registrable(host);
            String[] parts = host.split("\\.");
            String tld = parts[parts.length - 1];
            if (SHORTENERS.contains(reg) || SHORTENERS.contains(host)) {
                v.add(2, "🟠 رابط مختصر بيخبّي الموقع الحقيقي");
            }
            if (RISKY_TLDS.contains(tld)) v.add(2, "🟠 امتداد الموقع (." + tld + ") بيُستخدم كتير في الاحتيال");
            if (parts.length > 5) v.add(1, "🟠 عدد كبير جدًا من الأجزاء في اسم الموقع");
            if (host.length() > 50) v.add(1, "🟠 اسم الموقع طويل بشكل غير طبيعي");
            if (host.replace("xn--", "").chars().filter(ch -> ch == '-').count() >= 3) v.add(1, "🟠 اسم الموقع فيه شرطات كتير");

            // fake brand (phishing) — works on brand-new sites too
            for (Map.Entry<String, Set<String>> b : BRANDS.entrySet()) {
                String brand = b.getKey();
                if (b.getValue().contains(reg)) continue;
                boolean hit = false;
                for (String label : parts) {
                    String n = deLeet(label);
                    if (n.equals(brand) || n.startsWith(brand + "-") || n.endsWith("-" + brand)
                            || (brand.length() >= 6 && n.contains(brand) && !label.equals(n))) {
                        hit = true;
                        break;
                    }
                }
                if (hit) {
                    v.add(6, "🔴 بيقلّد " + brand + " لكنه مش الموقع الرسمي (احتمال تصيّد لسرقة حسابك)");
                    break;
                }
            }
        }
        if ("http".equals(scheme)) v.add(1, "🟠 الاتصال غير مشفّر (http)");
        if (pathLower.contains(".apk")) v.add(4, "🔴 الرابط بينزّل تطبيق APK مباشرة — أشهر طريقة لزرع برامج التجسس");
        if (v.score > 0) {
            for (String w : BAIT_WORDS) {
                if (pathLower.contains(w) || host.contains(w)) {
                    v.add(1, "🟠 فيه كلمات بتستدرجك (" + w + ")");
                    break;
                }
            }
        }

        // ---- short links: follow them and judge the real destination
        if (online && !ipHost && (SHORTENERS.contains(registrable(host)) || SHORTENERS.contains(host))) {
            String dest = expand(url);
            if (dest != null) {
                Verdict sub = analyze(dest, spy, true, protector);
                if (sub.host != null && !sub.host.equals(host)) {
                    v.reasons.add("↪️ الرابط المختصر بيودّي على: " + sub.host);
                    v.score += sub.score;
                    v.reasons.addAll(sub.reasons);
                    v.onlineChecked |= sub.onlineChecked;
                    return v;
                }
            }
        }

        // ---- 2. live threat intelligence
        if (online && !ipHost) {
            Boolean flagged = DnsMsg.isFlaggedByQuad9(host, protector);
            if (flagged != null) {
                v.onlineChecked = true;
                if (flagged) v.add(10, "🔴 مسجّل كموقع ضار (فيروسات/تصيّد) في قواعد بيانات التهديدات العالمية");
                else {
                    DnsMsg.Reply r = DnsMsg.lookup(DnsMsg.QUAD9_UNFILTERED, host, 1, protector);
                    if (r != null && r.rcode == DnsMsg.RCODE_NXDOMAIN) v.add(2, "🟠 الموقع ده مش موجود أصلًا");
                }
            }
        }
        return v;
    }

    /** Latin letters mixed with look-alike alphabets (e.g. Cyrillic "а" in "pаypal"). */
    static boolean isHomograph(String host) {
        String uni;
        try {
            uni = java.net.IDN.toUnicode(host);
        } catch (Exception e) {
            return true;
        }
        if (uni.contains("xn--")) return true; // could not be decoded by the standard rules: suspicious
        for (String label : uni.split("\\.")) {
            boolean latin = false, lookAlike = false;
            for (int i = 0; i < label.length(); i++) {
                char c = label.charAt(i);
                Character.UnicodeBlock b = Character.UnicodeBlock.of(c);
                if ((c >= 'a' && c <= 'z')) latin = true;
                if (b == Character.UnicodeBlock.CYRILLIC || b == Character.UnicodeBlock.GREEK
                        || b == Character.UnicodeBlock.LATIN_EXTENDED_A || b == Character.UnicodeBlock.LATIN_EXTENDED_B
                        || b == Character.UnicodeBlock.LATIN_1_SUPPLEMENT || b == Character.UnicodeBlock.IPA_EXTENSIONS) {
                    lookAlike = true;
                }
            }
            if (lookAlike || (latin && !label.matches("^[\\x00-\\x7F]*$"))) return true;
        }
        return false;
    }

    /** Follows up to 4 redirects of a short link without opening it in a browser. */
    static String expand(String url) {
        String current = url;
        for (int i = 0; i < 4; i++) {
            java.net.HttpURLConnection c = null;
            try {
                c = (java.net.HttpURLConnection) new java.net.URL(current).openConnection();
                c.setInstanceFollowRedirects(false);
                c.setRequestMethod("HEAD");
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                int code = c.getResponseCode();
                String loc = c.getHeaderField("Location");
                if (code >= 300 && code < 400 && loc != null) {
                    current = new java.net.URL(new java.net.URL(current), loc).toString();
                } else {
                    break;
                }
            } catch (Exception e) {
                break;
            } finally {
                if (c != null) c.disconnect();
            }
        }
        return current.equals(url) ? null : current;
    }
}
