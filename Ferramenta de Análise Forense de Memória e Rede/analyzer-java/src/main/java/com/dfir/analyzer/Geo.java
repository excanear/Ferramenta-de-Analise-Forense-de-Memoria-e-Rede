package com.dfir.analyzer;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * DNS reverso, país, ASN e organização dos IPs externos. Envia esses IPs ao
 * servidor DNS configurado e ao whois.cymru.com; --no-network desliga tudo.
 */
public class Geo {
    static final class Info {
        String host = "", country = "", asn = "", org = "";
    }

    private static final String SERVER = "whois.cymru.com";

    static Map<String, Info> lookup(Collection<String> ips, List<String> warnings) {
        Map<String, Info> result = new LinkedHashMap<>();
        for (String ip : ips) if (IpAddresses.isExternal(ip)) result.put(ip, new Info());
        if (result.isEmpty()) return result;

        try {
            parse(query(result.keySet()), result);
        } catch (IOException e) {
            warnings.add("País e ASN não consultados: sem resposta de " + SERVER + ".");
        }
        resolveHosts(result, warnings);
        return result;
    }

    /** Uma única conexão para todos os IPs, como o serviço pede. */
    private static List<String> query(Collection<String> ips) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(SERVER, 43), 5000);
            socket.setSoTimeout(10000);
            String request = "begin\nverbose\n" + String.join("\n", ips) + "\nend\n";
            socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            List<String> lines = new ArrayList<>();
            BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            for (String line; (line = reader.readLine()) != null; ) lines.add(line);
            return lines;
        }
    }

    /** Formato: AS | IP | prefixo | país | registro | data | organização */
    static void parse(List<String> lines, Map<String, Info> result) {
        for (String line : lines) {
            String[] f = line.split("\\|");
            if (f.length < 7) continue;
            Info info = result.get(f[1].trim());
            if (info == null) continue;
            info.asn = f[0].trim().matches("\\d+") ? "AS" + f[0].trim() : "";
            info.country = f[3].trim();
            info.org = f[6].trim();
        }
    }

    private static void resolveHosts(Map<String, Info> result, List<String> warnings) {
        ExecutorService pool = Executors.newFixedThreadPool(16, task -> {
            Thread thread = new Thread(task);
            thread.setDaemon(true); // Um DNS lento não pode segurar o programa
            return thread;
        });
        Map<String, Future<String>> names = new LinkedHashMap<>();
        for (String ip : result.keySet())
            names.put(ip, pool.submit(() -> IpAddresses.parse(ip).getCanonicalHostName()));

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        int pending = 0;
        for (Map.Entry<String, Future<String>> e : names.entrySet()) {
            try {
                String name = e.getValue().get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                // Sem registro PTR, o Java devolve o próprio IP
                if (IpAddresses.parse(name) == null) result.get(e.getKey()).host = name;
            } catch (Exception ex) { pending++; }
        }
        pool.shutdownNow();
        if (pending > 0) warnings.add("DNS reverso sem resposta para " + pending + " endereços.");
    }
}
