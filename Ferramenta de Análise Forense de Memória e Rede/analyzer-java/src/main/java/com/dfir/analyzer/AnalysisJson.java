package com.dfir.analyzer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonSerializer;
import java.io.File;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/** Análise completa em um único JSON na saída padrão. A evidência decifrada nunca vai para o disco. */
class AnalysisJson {
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping()
            .registerTypeHierarchyAdapter(Date.class, (JsonSerializer<Date>) (date, type, context) -> new JsonPrimitive(date.toInstant().toString()))
            .create();

    /** Falhas também saem em JSON, no campo error, com os mesmos códigos de saída. */
    static int run(String[] args, OutputStream out) {
        Map<String, Object> result;
        int code = 0;
        try {
            if (args.length < 2 || args.length > 3 || args.length == 3 && !args[2].equals("--no-network"))
                throw new IllegalArgumentException("Use --json <pacote.fpkg> <senha> [--no-network].");
            result = analyze(PackageReader.read(new File(args[0]), EvidenceAnalyzer.password(args[1])), args.length == 2);
        } catch (Exception e) {
            code = e instanceof IllegalArgumentException ? 1 : 2;
            result = Map.of("error", EvidenceAnalyzer.describe(e));
        }
        try (Writer writer = new OutputStreamWriter(out, StandardCharsets.UTF_8)) {
            GSON.toJson(result, writer);
        } catch (Exception e) {
            return 2; // Quem lia a saída já fechou
        }
        return code;
    }

    static Map<String, Object> analyze(PackageReader.Result pkg, boolean network) {
        EvidencePackage ev = EvidenceAnalyzer.evidence(pkg);
        List<Heuristics.Finding> findings = Heuristics.analyze(ev);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("geo", EvidenceAnalyzer.geo(ev, network)); // Antes das evidências: pode acrescentar limitações
        result.put("analyzedAt", Instant.now().toString());
        result.put("risk", PdfReportGenerator.calculateRiskLevel(findings));
        Map<String, Object> integrity = new LinkedHashMap<>();
        integrity.put("version", pkg.version);
        integrity.put("protection", pkg.protection);
        integrity.put("signature", pkg.signature);
        integrity.put("signer", pkg.signer);
        integrity.put("fingerprint", pkg.fingerprint);
        result.put("package", integrity);
        List<Map<String, Object>> list = new ArrayList<>();
        for (Heuristics.Finding f : findings) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", list.size() + 1);
            item.put("severity", f.severity);
            item.put("summary", f.summary);
            item.put("detail", f.detail);
            item.put("attackId", f.attackId);
            item.put("attackTactic", f.attackTactic);
            item.put("file", f.file);
            item.put("pid", f.pid);
            list.add(item);
        }
        result.put("findings", list);
        result.put("evidence", ev);
        return result;
    }

    static String toJson(Map<String, Object> result) { return GSON.toJson(result); }
}
