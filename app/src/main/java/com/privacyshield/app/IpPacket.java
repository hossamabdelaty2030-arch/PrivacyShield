package com.privacyshield.app;

import java.util.Arrays;

/** Reads a DNS-over-UDP/IPv4 packet from the VPN and builds the reply packet. Pure Java. */
public final class IpPacket {

    public final byte[] srcIp, dstIp;
    public final int srcPort, dstPort;
    public final byte[] payload;

    private IpPacket(byte[] srcIp, byte[] dstIp, int srcPort, int dstPort, byte[] payload) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.payload = payload;
    }

    /** Returns the packet if it is an IPv4 UDP datagram to port 53, else null. */
    public static IpPacket parseDnsQuery(byte[] p, int len) {
        if (len < 28 || ((p[0] >> 4) & 0x0F) != 4) return null;
        int ihl = (p[0] & 0x0F) * 4;
        if (ihl < 20 || len < ihl + 8) return null;
        if ((p[9] & 0xFF) != 17) return null; // UDP only
        int totalLen = ((p[2] & 0xFF) << 8) | (p[3] & 0xFF);
        if (totalLen > 0 && totalLen < len) len = totalLen;
        int srcPort = ((p[ihl] & 0xFF) << 8) | (p[ihl + 1] & 0xFF);
        int dstPort = ((p[ihl + 2] & 0xFF) << 8) | (p[ihl + 3] & 0xFF);
        if (dstPort != 53) return null;
        byte[] payload = Arrays.copyOfRange(p, ihl + 8, len);
        return new IpPacket(Arrays.copyOfRange(p, 12, 16), Arrays.copyOfRange(p, 16, 20), srcPort, dstPort, payload);
    }

    /** Builds the IPv4/UDP reply carrying {@code dns} back to whoever asked. */
    public byte[] reply(byte[] dns) {
        int total = 20 + 8 + dns.length;
        byte[] r = new byte[total];
        r[0] = 0x45;
        r[2] = (byte) (total >> 8);
        r[3] = (byte) total;
        r[6] = 0x40;          // don't fragment
        r[8] = 64;            // TTL
        r[9] = 17;            // UDP
        System.arraycopy(dstIp, 0, r, 12, 4); // from: the fake DNS server
        System.arraycopy(srcIp, 0, r, 16, 4); // to: the app that asked
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((r[i] & 0xFF) << 8) | (r[i + 1] & 0xFF);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        int cks = ~sum & 0xFFFF;
        r[10] = (byte) (cks >> 8);
        r[11] = (byte) cks;
        // UDP header (checksum 0 = not used, allowed for IPv4)
        r[20] = (byte) (dstPort >> 8);
        r[21] = (byte) dstPort;
        r[22] = (byte) (srcPort >> 8);
        r[23] = (byte) srcPort;
        int udpLen = 8 + dns.length;
        r[24] = (byte) (udpLen >> 8);
        r[25] = (byte) udpLen;
        System.arraycopy(dns, 0, r, 28, dns.length);
        return r;
    }
}
