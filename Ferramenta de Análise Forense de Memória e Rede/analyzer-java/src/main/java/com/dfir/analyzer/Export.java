package com.dfir.analyzer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import com.google.gson.annotations.SerializedName;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;

/** Grava o laudo e os achados. Com --export, a partir do JSON que o --json produziu: sem senha e sem repetir a análise. */
class Export {
    /** A parte do JSON da análise que o laudo usa. */
    private static class Analysis {
        Map<String, Geo.Info> geo;
        String analyzedAt;
        @SerializedName("package") Integrity integrity;
        List<Heuristics.Finding> findings;
        EvidencePackage evidence;
    }
    private static class Integrity {
        int version;
        PackageReader.Protection protection;
        PackageReader.Signature signature;
        String signer, fingerprint;
    }

    /** O resultado também sai em JSON: files com caminho, tamanho e SHA-256, ou error. */
    static int run(String[] args, InputStream in, OutputStream out) {
        Map<String, Object> result;
        int code = 0;
        try {
            File pdf = null, json = null, csv = null;
            for (int i = 0; i < args.length; i += 2) {
                File file = EvidenceAnalyzer.value(args, i);
                switch (args[i]) {
                    case "--pdf": pdf = file; break;
                    case "--ioc-json": json = file; break;
                    case "--ioc-csv": csv = file; break;
                    default: throw new IllegalArgumentException("Opção desconhecida: " + args[i]);
                }
            }
            if (args.length == 0) throw new IllegalArgumentException("Informe ao menos um arquivo: --pdf, --ioc-json ou --ioc-csv.");
            Analysis a = read(in);
            PackageReader.Result pkg = new PackageReader.Result(new byte[0], a.integrity.version, a.integrity.protection, a.integrity.signature, a.integrity.signer, a.integrity.fingerprint);
            Map<File, byte[]> files = render(pdf, json, csv, a.evidence, a.findings, pkg, a.geo, Date.from(Instant.parse(a.analyzedAt)));
            write(files);
            List<Map<String, Object>> written = new ArrayList<>();
            for (Map.Entry<File, byte[]> f : files.entrySet())
                written.add(Map.of("path", f.getKey().getAbsolutePath(), "size", f.getValue().length, "sha256", sha256(f.getValue())));
            result = Map.of("files", written);
        } catch (Exception e) {
            code = e instanceof IllegalArgumentException ? 1 : 2;
            result = Map.of("error", EvidenceAnalyzer.describe(e));
        }
        try { out.write(new GsonBuilder().disableHtmlEscaping().create().toJson(result).getBytes(StandardCharsets.UTF_8)); out.flush(); } catch (IOException e) { return 2; }
        return code;
    }

    private static Analysis read(InputStream in) throws IOException {
        try (Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            Analysis a = new Gson().fromJson(reader, Analysis.class);
            if (a == null || a.evidence == null || a.evidence.SystemInfo == null || a.findings == null || a.integrity == null || a.geo == null || a.analyzedAt == null)
                throw new JsonParseException("análise incompleta");
            a.evidence.normalize();
            return a;
        }
    }

    /** Monta tudo na memória antes de gravar: se um formato falhar, nenhum arquivo muda. */
    static Map<File, byte[]> render(File pdf, File json, File csv, EvidencePackage ev, List<Heuristics.Finding> findings,
                                    PackageReader.Result pkg, Map<String, Geo.Info> geo, Date analyzedAt) {
        Map<File, byte[]> files = new LinkedHashMap<>();
        if (pdf != null) files.put(pdf, PdfReportGenerator.generate(ev, findings, pkg, geo, analyzedAt));
        if (json != null) files.put(json, new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(findings).getBytes(StandardCharsets.UTF_8));
        if (csv != null) files.put(csv, toCsv(findings).getBytes(StandardCharsets.UTF_8));
        return files;
    }

    /** Grava ao lado e troca no fim: uma interrupção não deixa um arquivo pela metade com o nome final. */
    static void write(Map<File, byte[]> files) throws IOException {
        Map<Path, Path> partials = new LinkedHashMap<>();
        try {
            for (Map.Entry<File, byte[]> f : files.entrySet()) {
                Path target = f.getKey().getAbsoluteFile().toPath(), partial = target.resolveSibling(target.getFileName() + ".parcial");
                Files.createDirectories(target.getParent());
                partials.put(partial, target);
                Files.write(partial, f.getValue());
            }
            for (Map.Entry<Path, Path> p : partials.entrySet()) Files.move(p.getKey(), p.getValue(), StandardCopyOption.REPLACE_EXISTING);
        } finally {
            for (Path partial : partials.keySet()) Files.deleteIfExists(partial);
        }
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

    private static String sha256(byte[] data) {
        try { return HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance("SHA-256").digest(data)); } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
