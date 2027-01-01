package com.dfir.analyzer;

import com.lowagie.text.*;
import com.lowagie.text.pdf.*;
import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.text.SimpleDateFormat;
import java.util.*;

/** O laudo em PDF. Tudo o que vem do pacote passa por {@link #pdfText}. */
public class PdfReportGenerator {
    private static final Color INK = new Color(0x1E2226), MUTED = new Color(0x4B535C), LINE = new Color(0xBCC2C8), BAND = new Color(0xEEF0F2);
    private static final Color AMBER = new Color(0xF2B138), ON_AMBER = new Color(0x241A05);
    private static final Color HIGH = new Color(0xB3261E), MEDIUM = new Color(0x994600), LOW = new Color(0x23654C);
    private static final float MM = 72 / 25.4f, RULER = 12 * MM;

    private static final BaseFont SANS = font("IBMPlexSans-Regular.ttf"), BOLD = font("IBMPlexSans-SemiBold.ttf"), MONO = font("IBMPlexMono-Regular.ttf");
    private static final Font TEXT = new Font(SANS, 9.5f, Font.NORMAL, INK), STRONG = new Font(BOLD, 9.5f, Font.NORMAL, INK);
    private static final Font NOTE = new Font(SANS, 8.5f, Font.NORMAL, MUTED), CODE = new Font(MONO, 8, Font.NORMAL, INK);
    private static final Font H1 = new Font(BOLD, 20, Font.NORMAL, INK), H2 = new Font(BOLD, 12, Font.NORMAL, INK);

    private final Document doc = new Document(PageSize.A4, 50, 50, 50, 56);
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final PdfWriter writer = PdfWriter.getInstance(doc, out);
    private final EvidencePackage ev;
    private final java.util.List<Heuristics.Finding> findings;
    private final PackageReader.Result pkg;
    private final Map<String, Geo.Info> geo;
    private final Date analyzedAt;

    private PdfReportGenerator(EvidencePackage ev, java.util.List<Heuristics.Finding> findings, PackageReader.Result pkg, Map<String, Geo.Info> geo, Date analyzedAt) {
        this.ev = ev;
        this.findings = new ArrayList<>(findings);
        this.findings.sort(Comparator.comparingInt(f -> SEVERITIES.indexOf(f.severity)));
        this.pkg = pkg;
        this.geo = geo;
        this.analyzedAt = analyzedAt;
    }

    private static final java.util.List<String> SEVERITIES = java.util.List.of("High", "Medium", "Low");
    private static final Map<String, String> SEVERITY_NAMES = Map.of("High", "Alta", "Medium", "Média", "Low", "Baixa");
    private static final Map<String, String> TACTICS = Map.of("Persistence", "Persistência", "Command and Control", "Comando e controle",
            "Execution", "Execução", "Defense Evasion", "Evasão de defesas");

    /** Monta o PDF inteiro na memória: uma falha não deixa um arquivo pela metade no disco. */
    public static byte[] generate(EvidencePackage ev, java.util.List<Heuristics.Finding> findings, PackageReader.Result pkg,
                                  Map<String, Geo.Info> geo, Date analyzedAt) {
        return new PdfReportGenerator(ev, findings, pkg, geo, analyzedAt).build();
    }

    private byte[] build() {
        writer.setPageEvent(new Footer());
        writer.setViewerPreferences(PdfWriter.PageModeUseOutlines | PdfWriter.DisplayDocTitle);
        doc.addTitle("Laudo de análise forense: " + pdfText(safe(ev.SystemInfo.Hostname)));
        doc.addCreator("DFIR Forensics Toolkit");
        doc.open();
        writer.getExtraCatalog().put(PdfName.LANG, new PdfString("pt-BR"));
        cover();
        doc.newPage();
        summary();
        doc.newPage();
        findings();
        network();
        persistence();
        processes();
        doc.close();
        return out.toByteArray();
    }

    // ---------- Capa ----------

    private void cover() {
        PdfContentByte cb = writer.getDirectContent();
        ruler(cb);
        float left = RULER + 42, right = doc.getPageSize().getWidth() - 50, width = right - left;
        mark(cb, left, 712);
        write(cb, new Phrase("DFIR Forensics Toolkit", new Font(BOLD, 12, Font.NORMAL, INK)), left + 34, 719);

        ColumnText title = new ColumnText(cb);
        title.setSimpleColumn(left, 400, right, 660);
        add(title, "Laudo de análise forense", new Font(SANS, 16, Font.NORMAL, MUTED), 22);
        add(title, safe(ev.SystemInfo.Hostname), new Font(BOLD, 40, Font.NORMAL, INK), 46);
        String risk = calculateRiskLevel(findings);
        Paragraph level = new Paragraph(26, "Risco " + risk.toLowerCase(Locale.ROOT), new Font(BOLD, 16, Font.NORMAL, riskColor(risk)));
        level.setSpacingBefore(14);
        title.addElement(level);
        add(title, findings.isEmpty() ? "Nenhum padrão suspeito identificado." : count(findings.size(), "ponto a investigar", "pontos a investigar") + ".", new Font(SANS, 12, Font.NORMAL, INK), 18);
        title.go();

        custody(cb, left, 352, width);

        PdfPTable facts = new PdfPTable(new float[] {1.1f, 3});
        facts.setTotalWidth(width);
        fact(facts, "Usuário", ev.SystemInfo.Username);
        fact(facts, "Sistema operacional", ev.SystemInfo.OsVersion);
        fact(facts, "Coletado como administrador", ev.SystemInfo.IsElevated ? "Sim" : "Não");
        fact(facts, "Data da coleta", utc(ev.TimestampUtc));
        fact(facts, "Data da análise", utc(analyzedAt));
        facts.writeSelectedRows(0, -1, left, 262, cb);

        ColumnText note = new ColumnText(cb);
        note.setSimpleColumn(left, 40, right, 100);
        add(note, "Documento confidencial, gerado automaticamente. Um achado é um ponto a investigar, não a prova de um ataque.", NOTE, 12);
        note.go();
    }

    /** Régua em L das fotos de perícia, com marcas a cada milímetro. */
    private void ruler(PdfContentByte cb) {
        float width = doc.getPageSize().getWidth(), height = doc.getPageSize().getHeight();
        cb.setColorFill(AMBER);
        cb.rectangle(0, height - RULER, width, RULER);
        cb.rectangle(0, 0, RULER, height);
        cb.fill();
        cb.setColorStroke(ON_AMBER);
        cb.setLineWidth(0.5f);
        for (int mm = 0; RULER + mm * MM < height; mm++) {
            float length = (mm % 10 == 0 ? 5 : mm % 5 == 0 ? 3.5f : 2) * MM, x = RULER + mm * MM, y = height - RULER - mm * MM;
            if (x < width) { cb.moveTo(x, height - RULER); cb.lineTo(x, height - RULER + length); }
            if (y > 0) { cb.moveTo(RULER, y); cb.lineTo(RULER - length, y); }
        }
        cb.stroke();
        Font number = new Font(SANS, 7, Font.NORMAL, ON_AMBER);
        for (int cm = 1; RULER + cm * 10 * MM < height - 10; cm++) {
            float x = RULER + cm * 10 * MM, y = height - RULER - cm * 10 * MM;
            if (x < width - 10) ColumnText.showTextAligned(cb, Element.ALIGN_CENTER, new Phrase("" + cm, number), x, height - RULER + 6 * MM, 0);
            ColumnText.showTextAligned(cb, Element.ALIGN_RIGHT, new Phrase("" + cm, number), RULER - 6 * MM, y - 2.5f, 0);
        }
    }

    /** A marca do aplicativo, em uma área de 24 pontos. */
    private static void mark(PdfContentByte cb, float x, float y) {
        cb.setColorFill(AMBER);
        cb.moveTo(x, y + 24); cb.lineTo(x + 8.4f, y + 24); cb.lineTo(x + 8.4f, y + 8.4f);
        cb.lineTo(x + 24, y + 8.4f); cb.lineTo(x + 24, y); cb.lineTo(x, y); cb.fill();
        cb.setColorStroke(ON_AMBER);
        cb.setLineWidth(1.5f);
        for (float[] l : new float[][] {{3.6f, 19.2f, 8.4f, 19.2f}, {3.6f, 13.2f, 8.4f, 13.2f}, {13.2f, 8.4f, 13.2f, 3.6f}, {19.2f, 8.4f, 19.2f, 3.6f}}) {
            cb.moveTo(x + l[0], y + l[1]); cb.lineTo(x + l[2], y + l[3]);
        }
        cb.stroke();
    }

    /** Do computador investigado a este documento; rompe na assinatura inválida, como na tela. */
    private void custody(PdfContentByte cb, float left, float y, float width) {
        boolean broken = pkg.signature == PackageReader.Signature.INVALID;
        boolean signed = pkg.signature == PackageReader.Signature.VALID, closed = pkg.protection != PackageReader.Protection.NONE;
        String[][] stages = {
            {"done", "Coletado", shortUtc(ev.TimestampUtc)},
            closed ? new String[] {"done", "Protegido", pkg.protection == PackageReader.Protection.ENCRYPTED ? "AES-256-GCM" : "HMAC-SHA256"} : new String[] {"absent", "Sem proteção", "Alterações não seriam vistas"},
            signed ? new String[] {"done", "Assinado", pkg.fingerprint == null ? "" : "Certificado " + pkg.fingerprint.substring(0, 8) + "…"}
                : broken ? new String[] {"broken", "Assinatura inválida", "Não confie neste pacote"} : new String[] {"absent", "Sem assinatura", "Opcional"},
            {"done", "Analisado", shortUtc(analyzedAt)}};
        float step = width / stages.length, r = 7;
        for (int i = 0; i < stages.length; i++) {
            float x = left + r + i * step;
            boolean after = broken && i > 2, done = stages[i][0].equals("done") && !after;
            if (i < stages.length - 1) {
                cb.saveState();
                cb.setLineWidth(1.5f);
                cb.setColorStroke(broken && i == 2 ? MUTED : AMBER);
                if (broken && i == 2) cb.setLineDash(4, 4, 0);
                cb.moveTo(x + r + (broken && i == 2 ? 16 : 0), y); cb.lineTo(x + step - r, y); cb.stroke();
                cb.restoreState();
            }
            cb.setLineWidth(1.5f);
            cb.setColorFill(done ? AMBER : stages[i][0].equals("broken") ? HIGH : Color.WHITE);
            cb.setColorStroke(done ? AMBER : stages[i][0].equals("broken") ? HIGH : MUTED);
            cb.circle(x, y, r);
            cb.fillStroke();
            cb.setColorStroke(stages[i][0].equals("broken") ? Color.WHITE : done ? ON_AMBER : INK);
            switch (stages[i][0]) {
                case "done": cb.moveTo(x - 3, y); cb.lineTo(x - 1, y - 2.5f); cb.lineTo(x + 3.2f, y + 2.5f); break;
                case "broken": cb.moveTo(x - 2.5f, y - 2.5f); cb.lineTo(x + 2.5f, y + 2.5f); cb.moveTo(x - 2.5f, y + 2.5f); cb.lineTo(x + 2.5f, y - 2.5f); break;
                default: cb.moveTo(x - 3, y); cb.lineTo(x + 3, y);
            }
            cb.stroke();
            ColumnText text = new ColumnText(cb);
            text.setSimpleColumn(left + i * step, y - 60, left + (i + 1) * step - 6, y - 8);
            add(text, stages[i][1], new Font(BOLD, 9.5f, Font.NORMAL, stages[i][0].equals("broken") ? HIGH : INK), 13);
            add(text, stages[i][2], NOTE, 11);
            text.go();
        }
    }

    // ---------- Seções ----------

    private void summary() {
        section("Resumo");
        String risk = calculateRiskLevel(findings);
        Paragraph lead = text("Nível de risco: ", new Font(SANS, 12, Font.NORMAL, INK));
        lead.add(new Chunk(risk.toLowerCase(Locale.ROOT), new Font(BOLD, 12, Font.NORMAL, riskColor(risk))));
        lead.setSpacingAfter(12);
        doc.add(lead);

        Map<String, Integer> totals = new HashMap<>();
        for (Heuristics.Finding f : findings) totals.merge(f.severity, 1, Integer::sum);
        int most = Math.max(1, totals.values().stream().mapToInt(Integer::intValue).max().orElse(1));
        PdfPTable chart = table(1.1f, 6, 0.8f);
        for (String severity : SEVERITIES) {
            int total = totals.getOrDefault(severity, 0);
            PdfPCell label = plain(severityLabel(severity, SEVERITY_NAMES.get(severity)));
            PdfPCell bar = new PdfPCell(bar(total * 340f / most, color(severity)), false);
            bar.setBorder(0);
            bar.setVerticalAlignment(Element.ALIGN_MIDDLE);
            PdfPCell number = plain(new Phrase(number(total), STRONG));
            number.setHorizontalAlignment(Element.ALIGN_RIGHT);
            for (PdfPCell cell : new PdfPCell[] {label, bar, number}) { cell.setFixedHeight(20); chart.addCell(cell); }
        }
        chart.setSpacingAfter(6);
        doc.add(chart);
        doc.add(text(String.format("Foram analisados %s e %s.", count(ev.Processes.size(), "processo", "processos"), count(ev.Connections.size(), "conexão", "conexões")), NOTE));

        heading("Integridade do pacote");
        switch (pkg.protection) {
            case ENCRYPTED: status("Criptografia AES-256-GCM: conteúdo íntegro", LOW); break;
            case HMAC: status("HMAC-SHA256: conteúdo íntegro (pacote sem criptografia)", LOW); break;
            default: status("Sem criptografia e sem HMAC: uma alteração não seria percebida", MEDIUM);
        }
        switch (pkg.signature) {
            case VALID:
                status("Assinatura digital válida: o pacote não mudou desde que foi assinado", LOW);
                doc.add(text("Assinado por: " + pkg.signer, TEXT));
                Paragraph fingerprint = text("SHA-256 do certificado: ", TEXT);
                fingerprint.add(new Chunk(pdfText(safe(pkg.fingerprint)), CODE));
                doc.add(fingerprint);
                doc.add(text("A cadeia do certificado não é verificada. Confirme com o responsável que esta impressão digital é a dele.", NOTE));
                break;
            case INVALID: status("Assinatura digital INVÁLIDA: não confie neste pacote", HIGH); break;
            default: status("Pacote sem assinatura digital", MEDIUM);
        }

        tactics();
        if (!ev.Limitations.isEmpty()) {
            heading("O que faltou nesta análise");
            com.lowagie.text.List list = new com.lowagie.text.List(com.lowagie.text.List.UNORDERED, 10);
            list.setListSymbol(new Chunk("•", TEXT));
            for (String limitation : ev.Limitations) {
                ListItem item = new ListItem(13, pdfText(limitation), TEXT);
                item.setSpacingAfter(2);
                list.add(item);
            }
            doc.add(list);
        }
    }

    private void tactics() {
        heading("Táticas e técnicas (MITRE ATT&CK)");
        Map<String, Map<String, Integer>> tactics = new LinkedHashMap<>();
        for (Heuristics.Finding f : findings)
            if (f.attackTactic != null && !f.attackTactic.isEmpty())
                tactics.computeIfAbsent(f.attackTactic, t -> new LinkedHashMap<>()).merge(safe(f.attackId) + "  " + safe(f.summary), 1, Integer::sum);
        if (tactics.isEmpty()) { doc.add(text("Nenhuma técnica mapeada.", TEXT)); return; }
        java.util.List<String[]> rows = new ArrayList<>();
        tactics.forEach((tactic, techniques) -> {
            String name = TACTICS.getOrDefault(tactic, tactic);
            for (Map.Entry<String, Integer> t : techniques.entrySet()) { rows.add(new String[] {name, t.getKey(), number(t.getValue())}); name = " "; }
        });
        doc.add(grid(new float[] {1.5f, 4.6f, 0.8f}, new String[] {"Tática", "Técnica e achado", "Quantidade"}, rows, TEXT));
    }

    private void findings() {
        section("Achados");
        if (findings.isEmpty()) {
            doc.add(text("Nenhum padrão suspeito identificado. Isso não prova que o computador está limpo.", TEXT));
            return;
        }
        int position = 0;
        for (Heuristics.Finding f : findings) {
            PdfPTable box = table(0.5f, 9.5f);
            box.setKeepTogether(true);
            box.setSpacingAfter(4);
            PdfPCell severity = plain(new Phrase(new Chunk(bars(f.severity), 0, -1)));
            severity.setVerticalAlignment(Element.ALIGN_TOP);
            severity.setPaddingTop(9);
            PdfPCell body = new PdfPCell();
            body.setPadding(4);
            body.setPaddingBottom(9);
            for (PdfPCell cell : new PdfPCell[] {severity, body}) { cell.setBorder(Rectangle.TOP); cell.setBorderColor(LINE); cell.setBorderWidth(0.5f); }
            body.addElement(text(++position + ". " + safe(f.summary), STRONG));
            Paragraph detail = text(safe(f.detail), CODE);
            detail.setLeading(11.5f);
            detail.setSpacingBefore(3);
            body.addElement(detail);
            String note = "Severidade " + SEVERITY_NAMES.getOrDefault(f.severity, "não informada").toLowerCase(Locale.ROOT);
            if (f.attackId != null && !f.attackId.isEmpty()) note += ", " + f.attackId + ", " + TACTICS.getOrDefault(safe(f.attackTactic), safe(f.attackTactic)).toLowerCase(Locale.ROOT);
            Paragraph mitre = text(note, NOTE);
            mitre.setSpacingBefore(3);
            body.addElement(mitre);
            box.addCell(severity);
            box.addCell(body);
            doc.add(box);
        }
    }

    private void network() {
        nextSection("Conexões de rede");
        java.util.List<String[]> rows = new ArrayList<>();
        for (ConnectionInfo c : ev.Connections) {
            Geo.Info info = geo.get(c.RemoteAddress);
            String origin = info == null ? "" : String.join(" ", info.host, info.country, info.asn, info.org).trim().replaceAll(" +", " ");
            boolean hasRemote = c.RemoteAddress != null && !c.RemoteAddress.isEmpty() && !"Listen".equals(c.State);
            rows.add(new String[] {String.valueOf(c.Pid), c.ProcessName, c.Protocol + "/" + safe(c.AddressFamily),
                    c.LocalAddress + ":" + c.LocalPort, hasRemote ? c.RemoteAddress + ":" + c.RemotePort : "", c.State, origin});
        }
        list(null, new float[] {0.7f, 1.5f, 1.2f, 1.7f, 1.8f, 1.3f, 1.6f}, new String[] {"PID", "Processo", "Protocolo", "Local", "Destino", "Estado", "Host, país e ASN"}, rows);
    }

    private void persistence() {
        nextSection("O que inicia sozinho");
        java.util.List<String[]> rows = new ArrayList<>();
        for (RunKeyEntry r : ev.Registry.RunKeys) rows.add(new String[] {r.Hive + "\\" + r.KeyPath, r.Name, r.Value});
        list("Chaves Run e RunOnce", new float[] {2f, 1.3f, 3f}, new String[] {"Chave", "Nome", "Valor"}, rows);

        rows = new ArrayList<>();
        for (StartupItem i : ev.StartupItems) rows.add(new String[] {i.Scope, i.Path});
        list("Pastas de inicialização", new float[] {1f, 4f}, new String[] {"Escopo", "Arquivo"}, rows);

        rows = new ArrayList<>();
        for (WmiSubscription w : ev.WmiSubscriptions)
            rows.add(new String[] {w.ConsumerName, w.ConsumerType, w.FilterQuery, (text(w.CommandLine) + " " + text(w.ScriptText)).trim()});
        list("Assinaturas WMI", new float[] {1.3f, 1.5f, 2f, 2f}, new String[] {"Consumidor", "Tipo", "Filtro", "Comando ou script"}, rows);

        rows = new ArrayList<>();
        for (IfeoEntry i : ev.IfeoEntries) rows.add(new String[] {i.ExeName, i.Debugger, i.GlobalFlag});
        list("IFEO", new float[] {1.5f, 3f, 1f}, new String[] {"Executável", "Debugger", "GlobalFlag"}, rows);

        rows = new ArrayList<>();
        if (!"-".equals(safe(ev.AppInit.AppInitDlls)) || ev.AppInit.LoadAppInitDlls)
            rows.add(new String[] {ev.AppInit.AppInitDlls, ev.AppInit.LoadAppInitDlls ? "Sim" : "Não", ev.AppInit.RequireSignedAppInitDlls ? "Sim" : "Não"});
        list("AppInit_DLLs", new float[] {3f, 1f, 1.2f}, new String[] {"DLLs", "Habilitado", "Exige assinatura"}, rows);

        rows = new ArrayList<>();
        for (ServiceEntry i : ev.Registry.Services) if (i.StartType == 2) rows.add(new String[] {i.Name, i.ImagePath});
        list("Serviços automáticos, de " + number(ev.Registry.Services.size()) + " serviços e drivers", new float[] {1.5f, 3.5f}, new String[] {"Nome", "Executável"}, rows);

        rows = new ArrayList<>();
        for (ScheduledTaskEntry t : ev.ScheduledTasks) {
            String command = (safe(t.ExecPath) + " " + (t.Arguments == null ? "" : t.Arguments)).trim();
            rows.add(new String[] {t.TaskPath, t.Enabled ? "Ativada" : "Desativada", "-".equals(command) ? "(componente COM)" : command});
        }
        list("Tarefas agendadas", new float[] {2.2f, 1f, 3f}, new String[] {"Tarefa", "Estado", "Comando"}, rows);
    }

    private void processes() {
        nextSection("Processos");
        java.util.List<String[]> rows = new ArrayList<>();
        for (ProcessInfo p : ev.Processes)
            rows.add(new String[] {String.valueOf(p.Pid), String.valueOf(p.ParentPid), p.Name, p.Path, Heuristics.signature(p)});
        list(null, new float[] {0.7f, 0.8f, 1.6f, 3.1f, 1.2f}, new String[] {"PID", "PID pai", "Nome", "Caminho", "Assinatura"}, rows);
    }

    // ---------- Peças ----------

    private static void write(PdfContentByte cb, Phrase phrase, float x, float y) { ColumnText.showTextAligned(cb, Element.ALIGN_LEFT, phrase, x, y, 0); }

    private static void add(ColumnText column, String text, Font font, float leading) { column.addElement(new Paragraph(leading, pdfText(text), font)); }

    private static Paragraph text(String text, Font font) { return new Paragraph(font.getSize() * 1.45f, pdfText(text), font); }

    /** Título com entrada no índice lateral do PDF. */
    private void section(String title) {
        Paragraph p = new Paragraph(26, new Chunk(title, H1).setLocalDestination(title));
        p.setSpacingAfter(12);
        doc.add(p);
        new PdfOutline(writer.getRootOutline(), PdfAction.gotoLocalPage(title, false), title);
    }

    /** Continua na mesma página quando ainda cabe um começo decente. */
    private void nextSection(String title) {
        if (writer.getVerticalPosition(true) < 260) doc.newPage();
        else doc.add(new Paragraph(24, " ", TEXT));
        section(title);
    }

    private void heading(String title) {
        if (writer.getVerticalPosition(true) < 130) doc.newPage();
        Paragraph p = new Paragraph(17, pdfText(title), H2);
        p.setSpacingBefore(16);
        p.setSpacingAfter(5);
        doc.add(p);
    }

    private void status(String text, Color color) { doc.add(text(text, new Font(BOLD, 9.5f, Font.NORMAL, color))); }

    /** Todas as linhas, com a contagem, ou "Nenhum item". */
    private void list(String title, float[] widths, String[] headers, java.util.List<String[]> rows) {
        if (title != null) heading(title + " (" + number(rows.size()) + ")");
        else if (!rows.isEmpty()) doc.add(text(count(rows.size(), "item", "itens"), NOTE));
        if (rows.isEmpty()) doc.add(text("Nenhum item.", TEXT));
        else doc.add(grid(widths, headers, rows, new Font(MONO, 7, Font.NORMAL, INK)));
    }

    private static PdfPTable table(float... widths) {
        PdfPTable table = new PdfPTable(widths);
        table.setWidthPercentage(100);
        return table;
    }

    private static PdfPTable grid(float[] widths, String[] headers, java.util.List<String[]> rows, Font font) {
        PdfPTable table = table(widths);
        table.setSpacingBefore(6);
        table.setHeaderRows(1);
        for (String header : headers) {
            PdfPCell cell = plain(new Phrase(header, new Font(BOLD, 8, Font.NORMAL, INK)));
            cell.setBackgroundColor(BAND);
            cell.setPadding(5);
            table.addCell(cell);
        }
        for (String[] row : rows) for (String value : row) {
            PdfPCell cell = new PdfPCell(new Phrase(pdfText(safe(value)), font));
            cell.setLeading(0, 1.35f);
            cell.setBorder(Rectangle.BOTTOM);
            cell.setBorderColor(LINE);
            cell.setBorderWidth(0.4f);
            cell.setPadding(4);
            cell.setPaddingLeft(5);
            table.addCell(cell);
        }
        return table;
    }

    private static PdfPCell plain(Phrase phrase) {
        PdfPCell cell = new PdfPCell(phrase);
        cell.setBorder(0);
        cell.setPadding(0);
        cell.setVerticalAlignment(Element.ALIGN_MIDDLE);
        return cell;
    }

    private static void fact(PdfPTable table, String label, String value) {
        for (PdfPCell cell : new PdfPCell[] {new PdfPCell(new Phrase(label, NOTE)), new PdfPCell(new Phrase(pdfText(safe(value)), TEXT))}) {
            cell.setBorder(Rectangle.TOP);
            cell.setBorderColor(LINE);
            cell.setBorderWidth(0.5f);
            cell.setPadding(6);
            cell.setPaddingLeft(0);
            table.addCell(cell);
        }
    }

    private Phrase severityLabel(String severity, String label) {
        Phrase phrase = new Phrase(new Chunk(bars(severity), 0, -1));
        phrase.add(new Chunk("  " + label, TEXT));
        return phrase;
    }

    /** Uma, duas ou três barras: a severidade não depende só da cor. */
    private Image bars(String severity) {
        PdfTemplate t = writer.getDirectContent().createTemplate(10, 10);
        int filled = 3 - Math.max(0, SEVERITIES.indexOf(severity));
        for (int i = 0; i < 3; i++) {
            t.setColorFill(i < filled ? color(severity) : LINE);
            t.rectangle(i * 3.5f, 0, 2.8f, 4 + i * 3);
            t.fill();
        }
        return image(t);
    }

    private Image bar(float length, Color color) {
        PdfTemplate t = writer.getDirectContent().createTemplate(340, 9);
        t.setColorFill(BAND);
        t.rectangle(0, 0, 340, 9);
        t.fill();
        t.setColorFill(color);
        t.rectangle(0, 0, length, 9);
        t.fill();
        return image(t);
    }

    private static Image image(PdfTemplate template) {
        try { return Image.getInstance(template); } catch (BadElementException e) { throw new IllegalStateException(e); }
    }

    private static Color color(String severity) { return "High".equals(severity) ? HIGH : "Medium".equals(severity) ? MEDIUM : LOW; }

    static String calculateRiskLevel(java.util.List<Heuristics.Finding> findings) {
        int high = 0, medium = 0;
        for (Heuristics.Finding f : findings) {
            if ("High".equals(f.severity)) high++;
            else if ("Medium".equals(f.severity)) medium++;
        }
        if (high >= 3) return "CRÍTICO";
        if (high >= 1) return "ALTO";
        if (medium >= 3) return "MÉDIO";
        return "BAIXO";
    }

    private static Color riskColor(String level) { return level.equals("BAIXO") ? LOW : level.equals("MÉDIO") ? MEDIUM : HIGH; }

    private static String number(int n) { return String.format(Locale.forLanguageTag("pt-BR"), "%,d", n); }
    private static String count(int n, String one, String many) { return number(n) + " " + (n == 1 ? one : many); }
    private static String utc(Date date) { return format(date, "dd/MM/yyyy HH:mm:ss 'UTC'"); }
    private static String shortUtc(Date date) { return format(date, "dd/MM/yyyy HH:mm 'UTC'"); }

    private static String format(Date date, String pattern) {
        if (date == null) return "não informada";
        SimpleDateFormat format = new SimpleDateFormat(pattern);
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(date);
    }

    /** Um caractere sem desenho na fonte, ou invisível, aparece como código: em branco, esconderia evidência. */
    static String pdfText(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            int type = Character.getType(c);
            boolean visible = type != Character.CONTROL && type != Character.FORMAT && type != Character.LINE_SEPARATOR
                    && type != Character.PARAGRAPH_SEPARATOR && SANS.charExists(c) && BOLD.charExists(c) && MONO.charExists(c);
            out.append(visible || c == '\n' ? String.valueOf(c) : String.format("\\u%04X", (int) c));
        }
        return out.toString();
    }

    private static String text(String s) { return s == null ? "" : s; }
    private static String safe(String s) { return s == null || s.isEmpty() ? "-" : s; }

    private static BaseFont font(String name) {
        try (InputStream in = PdfReportGenerator.class.getResourceAsStream("/fonts/" + name)) {
            return BaseFont.createFont(name, BaseFont.IDENTITY_H, BaseFont.EMBEDDED, true, in.readAllBytes(), null);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Rodapé com o total de páginas, que só se conhece no fim. */
    private class Footer extends PdfPageEventHelper {
        private PdfTemplate total;

        @Override
        public void onOpenDocument(PdfWriter writer, Document document) { total = writer.getDirectContent().createTemplate(40, 12); }

        @Override
        public void onEndPage(PdfWriter writer, Document document) {
            if (writer.getPageNumber() == 1) return;
            PdfContentByte cb = writer.getDirectContent();
            write(cb, new Phrase("Laudo de " + pdfText(safe(ev.SystemInfo.Hostname)) + ", confidencial", NOTE), document.left(), 30);
            String page = "Página " + writer.getPageNumber() + " de ";
            float x = document.right() - 70;
            write(cb, new Phrase(page, NOTE), x, 30);
            cb.addTemplate(total, x + SANS.getWidthPoint(page, NOTE.getSize()), 30);
        }

        @Override
        public void onCloseDocument(PdfWriter writer, Document document) {
            total.beginText();
            total.setFontAndSize(SANS, NOTE.getSize());
            total.setColorFill(MUTED);
            total.showText(String.valueOf(writer.getPageNumber() - 1));
            total.endText();
        }
    }
}
