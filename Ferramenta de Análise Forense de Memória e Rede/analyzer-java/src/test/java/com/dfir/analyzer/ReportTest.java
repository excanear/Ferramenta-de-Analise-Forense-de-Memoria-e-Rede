package com.dfir.analyzer;

import static org.junit.jupiter.api.Assertions.*;

import com.lowagie.text.pdf.PdfReader;
import com.lowagie.text.pdf.parser.PdfTextExtractor;
import java.io.File;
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
    void reportIsCompleteAndInUtc(@TempDir Path dir) throws Exception {
        EvidencePackage ev = HeuristicsTest.evidence();
        ev.TimestampUtc = new Date(1_798_729_200_000L); // 31/12/2026 15:00:00 UTC
        ev.Limitations.add("Item negado");
        for (int i = 0; i < 120; i++) {
            ProcessInfo p = new ProcessInfo(); p.Pid = i; p.Name = "proc" + i + "x"; ev.Processes.add(p);
            ConnectionInfo c = new ConnectionInfo(); c.Protocol = "TCP"; c.ProcessName = "conn" + i + "x"; c.LocalAddress = "10.0.0.1"; c.RemoteAddress = "8.8.8.8"; c.State = "Established"; ev.Connections.add(c);
        }
        WmiSubscription w = new WmiSubscription(); w.ConsumerName = "MalWmi"; w.ConsumerType = "CommandLineEventConsumer"; ev.WmiSubscriptions.add(w);
        IfeoEntry e = new IfeoEntry(); e.ExeName = "sethc"; e.Debugger = "cmd"; ev.IfeoEntries.add(e);

        File pdf = dir.resolve("r.pdf").toFile();
        PdfReportGenerator.generate(pdf, ev, Heuristics.analyze(ev),
                new PackageReader.Result(new byte[0], 2, PackageReader.Protection.HMAC, PackageReader.Signature.INVALID, null, null), Map.of());
        PdfReader reader = new PdfReader(java.nio.file.Files.readAllBytes(pdf.toPath()));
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
    }

    @Test
    void csvKeepsValuesAndBlocksFormulas() {
        String csv = EvidenceAnalyzer.toCsv(List.of(finding("a,\"b\""), finding("=HYPERLINK(1)")));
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
