package com.privacyshield.app;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

/** Tiny DNS helpers (pure Java): read a query, build a "blocked" answer, ask a resolver. */
public final class DnsMsg {

    /** Quad9: blocks domains listed by 20+ threat-intelligence feeds, updated continuously. */
    public static final String QUAD9_FILTERED = "9.9.9.9";
    public static final String QUAD9_FILTERED_2 = "149.112.112.112";
    /** Same provider without the threat filter — used to tell "blocked as malicious" from "doesn't exist". */
    public static final String QUAD9_UNFILTERED = "9.9.9.10";

    public static final int RCODE_OK = 0, RCODE_NXDOMAIN = 3;

    private static final SecureRandom RNG = new SecureRandom();

    private DnsMsg() {}

    public interface SocketProtector {
        void protect(DatagramSocket s);
    }

    /** Result of a lookup: rcode + number of answers. */
    public static final class Reply {
        public final int rcode, answers;

        Reply(int rcode, int answers) {
            this.rcode = rcode;
            this.answers = answers;
        }
    }

    public static int rcode(byte[] msg) {
        return msg.length > 3 ? (msg[3] & 0x0F) : -1;
    }

    public static int answerCount(byte[] msg) {
        return msg.length > 7 ? (((msg[6] & 0xFF) << 8) | (msg[7] & 0xFF)) : 0;
    }

    /** End offset of the (first) question name, or -1. */
    private static int nameEnd(byte[] msg) {
        int i = 12;
        while (i < msg.length) {
            int len = msg[i] & 0xFF;
            if (len == 0) return i + 1;
            if ((len & 0xC0) != 0) return i + 2; // compression pointer (unusual in queries)
            i += len + 1;
        }
        return -1;
    }

    public static String questionName(byte[] msg) {
        if (msg.length < 13) return null;
        StringBuilder sb = new StringBuilder();
        int i = 12;
        while (i < msg.length) {
            int len = msg[i] & 0xFF;
            if (len == 0) break;
            if ((len & 0xC0) != 0 || i + 1 + len > msg.length) return null;
            if (sb.length() > 0) sb.append('.');
            sb.append(new String(msg, i + 1, len, java.nio.charset.StandardCharsets.ISO_8859_1));
            i += len + 1;
        }
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    public static int questionType(byte[] msg) {
        int e = nameEnd(msg);
        if (e < 0 || e + 2 > msg.length) return -1;
        return ((msg[e] & 0xFF) << 8) | (msg[e + 1] & 0xFF);
    }

    /** Builds an NXDOMAIN answer for a query (header + question only). */
    public static byte[] nxdomain(byte[] query) {
        int e = nameEnd(query);
        if (e < 0 || e + 4 > query.length) return null;
        byte[] r = Arrays.copyOf(query, e + 4);
        r[2] = (byte) ((query[2] & 0x01) | 0x80);   // QR=1, keep RD
        r[3] = (byte) (0x80 | RCODE_NXDOMAIN);      // RA=1, NXDOMAIN
        r[4] = 0; r[5] = 1;                          // QDCOUNT=1
        r[6] = 0; r[7] = 0; r[8] = 0; r[9] = 0; r[10] = 0; r[11] = 0;
        return r;
    }

    public static byte[] buildQuery(String name, int type) {
        String[] labels = name.split("\\.");
        int len = 12 + 1 + 4;
        for (String l : labels) len += 1 + l.length();
        byte[] q = new byte[len];
        int id = RNG.nextInt(0xFFFF);
        q[0] = (byte) (id >> 8); q[1] = (byte) id;
        q[2] = 0x01; q[3] = 0x00;  // RD
        q[5] = 1;                  // QDCOUNT
        int i = 12;
        for (String l : labels) {
            byte[] b = l.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            q[i++] = (byte) b.length;
            System.arraycopy(b, 0, q, i, b.length);
            i += b.length;
        }
        q[i++] = 0;
        q[i++] = (byte) (type >> 8); q[i++] = (byte) type;
        q[i++] = 0; q[i] = 1;      // class IN
        return q;
    }

    /** Sends raw DNS bytes to a resolver and returns the raw answer (null on failure). */
    public static byte[] exchange(String server, byte[] query, int timeoutMs, SocketProtector protector) {
        try (DatagramSocket s = new DatagramSocket()) {
            if (protector != null) protector.protect(s);
            s.setSoTimeout(timeoutMs);
            InetAddress addr = InetAddress.getByName(server);
            s.send(new DatagramPacket(query, query.length, addr, 53));
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            s.receive(p);
            if (p.getLength() < 12 || buf[0] != query[0] || buf[1] != query[1]) return null;
            return Arrays.copyOf(buf, p.getLength());
        } catch (Exception e) {
            return null;
        }
    }

    public static Reply lookup(String server, String name, int type, SocketProtector protector) {
        byte[] ans = exchange(server, buildQuery(name, type), 3500, protector);
        if (ans == null) return null;
        return new Reply(rcode(ans), answerCount(ans));
    }

    /**
     * Asks Quad9 whether a domain is on its threat lists:
     * blocked (NXDOMAIN) on the filtered resolver but real on the unfiltered one = malicious.
     * Returns TRUE / FALSE, or null if the check could not run (offline).
     */
    public static Boolean isFlaggedByQuad9(String host, SocketProtector protector) {
        Reply filtered = lookup(QUAD9_FILTERED, host, 1, protector);
        if (filtered == null) filtered = lookup(QUAD9_FILTERED_2, host, 1, protector);
        if (filtered == null) return null;
        if (filtered.rcode != RCODE_NXDOMAIN) return Boolean.FALSE;
        Reply open = lookup(QUAD9_UNFILTERED, host, 1, protector);
        if (open == null) return null;
        return open.rcode == RCODE_OK ? Boolean.TRUE : Boolean.FALSE;
    }
}
