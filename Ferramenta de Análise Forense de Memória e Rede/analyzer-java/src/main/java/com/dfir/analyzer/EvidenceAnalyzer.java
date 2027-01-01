package com.dfir.analyzer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.util.*;

public class EvidenceAnalyzer {
    private static final String PASSWORD_VARIABLE = "FPKG_PASSWORD";
    private static final String USAGE = String.join(System.lineSeparator(),
            "Uso: java -jar analyzer.jar <pacote.fpkg> <senha> <relatorio.pdf> [opções]",
            "     java -jar analyzer.jar --json <pacote.fpkg> <senha> [--no-network]",
            "",
            "Use - no lugar da senha para lê-la da variável de ambiente " + PASSWORD_VARIABLE + ".",
            "",
            "Com --json, a análise completa sai na saída padrão e nada é gravado em disco.",
            "",
            "Opções:",
            "  --no-network        Não consulta DNS reverso, país e ASN",
            "  --ioc-json <saida>  Exporta os achados em JSON",
            "  --ioc-csv <saida>   Exporta os achados em CSV",
            "",
            "Código de saída: 0 = relatório gerado, 1 = uso incorreto, 2 = falha.");

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        if (args.length == 1 && (args[0].equals("--help") || args[0].equals("-h"))) {
            System.out.println(USAGE);
            return 0;
        }
        if (args.length > 0 && args[0].equals("--json"))
            return AnalysisJson.run(Arrays.copyOfRange(args, 1, args.length), System.out);
        boolean network = true;
        File iocJson = null, iocCsv = null;
        String password;
        try {
            if (args.length < 3 || args[2].startsWith("--")) throw new IllegalArgumentException("Informe o pacote, a senha e o PDF.");
            for (int i = 3; i < args.length; i++) {
                switch (args[i]) {
                    case "--no-network": network = false; break;
                    case "--ioc-json": iocJson = value(args, i++); break;
                    case "--ioc-csv": iocCsv = value(args, i++); break;
                    default: throw new IllegalArgumentException("Opção desconhecida: " + args[i]);
                }
            }
            password = password(args[1]);
        } catch (IllegalArgumentException e) {
            System.err.println("Erro: " + e.getMessage() + System.lineSeparator() + System.lineSeparator() + USAGE);
            return 1;
        }

        try {
            analyze(new File(args[0]), password, new File(args[2]), network, iocJson, iocCsv);
            return 0;
        } catch (Exception e) {
            System.err.println("Erro: " + describe(e));
        }
        return 2;
    }

    static String password(String argument) {
        if (!argument.equals("-")) return argument;
        String value = System.getenv(PASSWORD_VARIABLE);
        if (value == null) throw new IllegalArgumentException("A variável de ambiente " + PASSWORD_VARIABLE + " não está definida.");
        return value;
    }

    static String describe(Exception e) {
        if (e instanceof NoSuchFileException) return "arquivo não encontrado: " + ((NoSuchFileException) e).getFile();
        if (e instanceof AccessDeniedException) return "acesso negado: " + ((AccessDeniedException) e).getFile();
        if (e instanceof JsonParseException) return "o conteúdo do pacote não é um JSON de evidências válido.";
        return e.getMessage() != null ? e.getMessage() : e.toString();
    }

    static EvidencePackage evidence(PackageReader.Result pkg) {
        EvidencePackage ev = new Gson().fromJson(new String(pkg.data, StandardCharsets.UTF_8), EvidencePackage.class);
        if (ev == null || ev.SystemInfo == null)
            throw new JsonParseException("sem SystemInfo");
        ev.normalize();
        return ev;
    }

    static Map<String, Geo.Info> geo(EvidencePackage ev, boolean network) {
        if (!network) {
            ev.Limitations.add("Análise offline: DNS reverso, país e ASN não consultados.");
            return Map.of();
        }
        Set<String> ips = new LinkedHashSet<>();
        for (ConnectionInfo c : ev.Connections) ips.add(c.RemoteAddress);
        return Geo.lookup(ips, ev.Limitations);
    }

    private static void analyze(File input, String password, File pdf, boolean network, File iocJson, File iocCsv) throws Exception {
        System.out.println("Lendo o pacote...");
        PackageReader.Result pkg = PackageReader.read(input, password);
        EvidencePackage ev = evidence(pkg);
        if (pkg.signature == PackageReader.Signature.INVALID)
            System.err.println("ATENÇÃO: a assinatura digital do pacote é inválida.");
        if (pkg.protection == PackageReader.Protection.NONE && pkg.signature != PackageReader.Signature.VALID)
            System.err.println("ATENÇÃO: o pacote não tem proteção de integridade; uma alteração não seria percebida.");

        System.out.println("Aplicando heurísticas...");
        List<Heuristics.Finding> findings = Heuristics.analyze(ev);

        System.out.println(network ? "Consultando DNS reverso, país e ASN dos IPs externos..." : "Modo offline: nenhuma consulta de rede.");
        Map<String, Geo.Info> geo = geo(ev, network);

        System.out.println("Gerando o relatório...");
        createParent(pdf);
        PdfReportGenerator.generate(pdf, ev, findings, pkg, geo);
        if (iocJson != null) {
            createParent(iocJson);
            Files.writeString(iocJson.toPath(), new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(findings));
            System.out.println("IOCs JSON: " + iocJson.getAbsolutePath());
        }
        if (iocCsv != null) {
            createParent(iocCsv);
            Files.writeString(iocCsv.toPath(), toCsv(findings));
            System.out.println("IOCs CSV: " + iocCsv.getAbsolutePath());
        }
        System.out.println(findings.size() + " achados. Relatório: " + pdf.getAbsolutePath());
    }

    static String toCsv(List<Heuristics.Finding> findings) {
        StringBuilder csv = new StringBuilder("\uFEFFseverity,summary,detail,attackId,attackTactic\r\n"); // BOM: acentos no Excel
        for (Heuristics.Finding f : findings)
            csv.append(String.join(",", cell(f.severity), cell(f.summary), cell(f.detail), cell(f.attackId), cell(f.attackTactic))).append("\r\n");
        return csv.toString();
    }

    private static String cell(String s) {
        if (s == null) return "";
        // Uma evidência que comece com estes sinais viraria fórmula na planilha
        if (!s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    private static File value(String[] args, int i) {
        if (i + 1 >= args.length) throw new IllegalArgumentException("Falta o valor de " + args[i] + ".");
        return new File(args[i + 1]);
    }

    private static void createParent(File file) throws IOException {
        Files.createDirectories(file.getAbsoluteFile().getParentFile().toPath());
    }
}
