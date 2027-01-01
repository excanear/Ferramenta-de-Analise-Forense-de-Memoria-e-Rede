package com.dfir.analyzer;

import java.net.Inet6Address;
import java.net.InetAddress;

final class IpAddresses {
    private IpAddresses() {}

    /** Lê um IP literal. Nunca consulta DNS: um nome de host devolve null. */
    static InetAddress parse(String ip) {
        if (ip == null) return null;
        int scope = ip.indexOf('%');
        String literal = scope >= 0 ? ip.substring(0, scope) : ip;
        boolean v4 = literal.matches("\\d{1,3}(\\.\\d{1,3}){3}");
        boolean v6 = literal.contains(":") && literal.matches("[0-9a-fA-F:.]+");
        if (!v4 && !v6) return null;
        try { return InetAddress.getByName(literal); } catch (Exception e) { return null; }
    }

    /** Endereço da internet, fora das faixas locais, privadas e reservadas. */
    static boolean isExternal(String ip) {
        InetAddress a = parse(ip);
        if (a == null || a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress()
                || a.isSiteLocalAddress() || a.isMulticastAddress()) return false;
        byte[] b = a.getAddress();
        int first = b[0] & 0xFF, second = b[1] & 0xFF;
        if (a instanceof Inet6Address) return (first & 0xFE) != 0xFC; // fc00::/7
        boolean sharedByProvider = first == 100 && second >= 64 && second <= 127; // CGNAT, RFC 6598
        return first != 0 && first < 240 && !sharedByProvider;
    }
}
