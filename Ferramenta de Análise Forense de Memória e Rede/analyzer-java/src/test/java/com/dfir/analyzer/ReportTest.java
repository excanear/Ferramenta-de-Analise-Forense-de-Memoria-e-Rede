package com.dfir.analyzer;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonParser;
import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.parser.PdfTextExtractor;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class ReportTest {
    private static Heuristics.Finding finding(String detail) {
        Heuristics.Finding f = new Heuristics.Finding();
        f.severity = "Low"; f.summary = "Resumo"; f.detail = detail; f.attackId = ""; f.attackTactic = "";
        return f;
    }

    @Test
    void reportIsCompleteAndInUtc() throws Exception {
        EvidencePackage ev = HeuristicsTest.evidence();
        ev.TimestampUtc = new Date(1_798_729_200_000L); // 31/12/2026 15:00:00 UTC
        ev.Limitations.add("Item negado");
        for (int i = 0; i < 120; i++) {
            ProcessInfo p = new ProcessInfo(); p.Pid = i; p.Name = "proc" + i + "x"; ev.Processes.add(p);
            ConnectionInfo c = new ConnectionInfo(); c.Protocol = "TCP"; c.ProcessName = "conn" + i + "x"; c.LocalAddress = "10.0.0.1"; c.RemoteAddress = "8.8.8.8"; c.State = "Established"; ev.Connections.add(c);
        }
        WmiSubscription w = new WmiSubscription(); w.ConsumerName = "MalWmi"; w.ConsumerType = "CommandLineEventConsumer"; ev.WmiSubscriptions.add(w);
        IfeoEntry e = new IfeoEntry(); e.ExeName = "sethc"; e.Debugger = "cmd"; ev.IfeoEntries.add(e);

        byte[] pdf = PdfReportGenerator.generate(ev, Heuristics.analyze(ev),
                new PackageReader.Result(new byte[0], 2, PackageReader.Protection.HMAC, PackageReader.Signature.INVALID, null, null), Map.of(), new Date());
        PdfReader reader = new PdfReader(pdf);
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= reader.getNumberOfPages(); i++) sb.append(new PdfTextExtractor(reader).getTextFromPage(i));
        String text = sb.toString().replaceAll("\\s+", "");
        for (int i = 0; i < 120; i++) {
            assertTrue(text.contains("proc" + i + "x"), "processo " + i);
            assertTrue(text.contains("conn" + i + "x"), "conexão " + i);
        }
        for (String expected : List.of("31/12/202615:00:00UTC", "MalWmi", "sethc", "INVÁLIDA", "Itemnegado"))
            assertTrue(text.contains(expected), expected);
    }

    @Test
    void unsupportedCharactersStayVisible() {
        assertEquals("ação \\u6076.exe", PdfReportGenerator.pdfText("ação \u6076.exe"));
        assertEquals("\\u202Egpj.exe", PdfReportGenerator.pdfText("\u202Egpj.exe")); // Inverte a leitura do nome
    }

    /** O que sai do aplicativo tem que ser o mesmo que sai da linha de comando. */
    @Test
    void exportsFromTheSavedAnalysis(@TempDir Path dir) throws Exception {
        String evidence = "{\"TimestampUtc\":\"2026-12-31T15:00:00Z\",\"SystemInfo\":{\"Hostname\":\"PÇ-1\"},\"Processes\":[{\"Pid\":7,\"Name\":\"a.exe\",\"Path\":\"C:\\\\x\\\\a.exe\",\"SignatureStatus\":\"NotSigned\"}]}";
        PackageReader.Result pkg = new PackageReader.Result(evidence.getBytes(StandardCharsets.UTF_8), 2, PackageReader.Protection.NONE, PackageReader.Signature.ABSENT, null, null);
        byte[] analysis = AnalysisJson.toJson(AnalysisJson.analyze(pkg, false)).getBytes(StandardCharsets.UTF_8);
        String pdf = dir.resolve("nova/r.pdf").toString(), json = dir.resolve("r.json").toString(), csv = dir.resolve("r.csv").toString();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertEquals(0, Export.run(new String[] {"--pdf", pdf, "--ioc-json", json, "--ioc-csv", csv}, new ByteArrayInputStream(analysis), out), out::toString);
        assertEquals(3, JsonParser.parseString(out.toString(StandardCharsets.UTF_8)).getAsJsonObject().getAsJsonArray("files").size());
        List<Heuristics.Finding> direct = Heuristics.analyze(EvidenceAnalyzer.evidence(pkg));
        assertEquals(Export.toCsv(direct), Files.readString(Path.of(csv)));
        assertEquals(new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(direct), Files.readString(Path.of(json)));
        assertTrue(new PdfTextExtractor(new PdfReader(Files.readAllBytes(Path.of(pdf)))).getTextFromPage(2).contains("offline"));
        try (var files = Files.list(dir)) { assertEquals(3, files.count()); } // Nenhum .parcial

        assertEquals(1, Export.run(new String[0], new ByteArrayInputStream(analysis), new ByteArrayOutputStream()));
        assertEquals(1, Export.run(new String[] {"--pdf"}, new ByteArrayInputStream(analysis), new ByteArrayOutputStream()));
        assertEquals(2, Export.run(new String[] {"--pdf", dir.resolve("x.pdf").toString()}, new ByteArrayInputStream("{}".getBytes()), new ByteArrayOutputStream()));
        assertFalse(Files.exists(dir.resolve("x.pdf")));
    }

    @Test
    void csvKeepsValuesAndBlocksFormulas() {
        String csv = Export.toCsv(List.of(finding("a,\"b\""), finding("=HYPERLINK(1)")));
        assertTrue(csv.contains("\"a,\"\"b\"\"\""));
        assertTrue(csv.contains("\"'=HYPERLINK(1)\""));
    }

    @Test
    void parsesWhoisAnswer() {
        Map<String, Geo.Info> ips = new HashMap<>(Map.of("8.8.8.8", new Geo.Info()));
        Geo.parse(List.of("Bulk mode; whois.cymru.com", "15169   | 8.8.8.8          | 8.8.8.0/24          | US | arin     | 2023-12-28 | GOOGLE - Google LLC, US"), ips);
        assertEquals("AS15169 US GOOGLE - Google LLC, US", ips.get("8.8.8.8").asn + " " + ips.get("8.8.8.8").country + " " + ips.get("8.8.8.8").org);
    }

    @Test
    void usageErrorsReturnOne() {
        assertEquals(1, EvidenceAnalyzer.run(new String[]{"a"}));
        assertEquals(1, EvidenceAnalyzer.run(new String[]{"a", "b", "c", "--ioc-jsn", "x"}));
        assertEquals(2, EvidenceAnalyzer.run(new String[]{"nao-existe.fpkg", "b", "c.pdf"}));
    }
}
