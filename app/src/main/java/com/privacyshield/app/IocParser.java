package com.privacyshield.app;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Minimal reader for Echap's stalkerware ioc.yaml (no YAML library needed).
 * Extracts, for every known spyware family: package names, signing-certificate SHA-1s,
 * and websites / command-and-control domains.
 * Pure Java so it can be unit-tested off-device.
 */
public final class IocParser {

    public static final class Data {
        public final Map<String, String> packages = new HashMap<>();
        public final Map<String, String> certs = new HashMap<>();
        public final Map<String, String> domains = new HashMap<>();
        public int families = 0;

        public boolean looksValid() {
            return families > 20 && packages.size() > 50;
        }
    }

    private IocParser() {}

    public static Data parse(String yaml) {
        Data d = new Data();
        String name = null;
        String section = null;
        for (String raw : yaml.split("\n")) {
            String line = raw.replace("\r", "");
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("#")) continue;

            if (line.startsWith("- name:")) {
                name = clean(line.substring(7));
                section = null;
                d.families++;
                continue;
            }
            int indent = 0;
            while (indent < line.length() && line.charAt(indent) == ' ') indent++;

            if (t.startsWith("- ")) {
                String v = clean(t.substring(2));
                if (name == null || section == null || v.isEmpty()) continue;
                switch (section) {
                    case "packages":
                        d.packages.put(v, name);
                        break;
                    case "certificates":
                        d.certs.put(v.toUpperCase(Locale.ROOT).replace(":", ""), name);
                        break;
                    case "websites":
                    case "c2.domains":
                        d.domains.put(v.toLowerCase(Locale.ROOT), name);
                        break;
                    default:
                        break;
                }
                continue;
            }
            if (t.endsWith(":")) {
                String key = t.substring(0, t.length() - 1).trim();
                if (indent <= 2) {
                    section = key;
                } else {
                    String top = section == null ? "" : (section.contains(".")
                            ? section.substring(0, section.indexOf('.')) : section);
                    section = top + "." + key;
                }
                continue;
            }
            // "key: value" on one line ends any open list at that level.
            if (indent <= 2) section = null;
        }
        return d;
    }

    private static String clean(String s) {
        s = s.trim();
        int hash = s.indexOf(" #");
        if (hash >= 0) s = s.substring(0, hash).trim();
        if (s.length() >= 2 && ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith("\"") && s.endsWith("\"")))) {
            s = s.substring(1, s.length() - 1);
        }
        return s.trim();
    }

    /** Looks a host (and each parent domain) up in the domain map. Returns the spyware name or null. */
    public static String matchDomain(Map<String, String> domains, String host) {
        if (host == null) return null;
        String h = host.toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        while (true) {
            String n = domains.get(h);
            if (n != null) return n;
            int dot = h.indexOf('.');
            if (dot < 0 || h.indexOf('.', dot + 1) < 0) return null; // stop at the registrable domain
            h = h.substring(dot + 1);
        }
    }
}
