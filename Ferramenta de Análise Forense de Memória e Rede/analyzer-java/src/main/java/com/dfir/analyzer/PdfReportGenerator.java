package com.dfir.analyzer;

import com.lowagie.text.*;
import com.lowagie.text.pdf.*;
import java.awt.Color;
import java.io.*;
import java.text.SimpleDateFormat;
import java.util.*;

public class PdfReportGenerator {
    
    private static final Color PRIMARY_COLOR = new Color(41, 128, 185);
    private static final Color DANGER_COLOR = new Color(231, 76, 60);
    private static final Color WARNING_COLOR = new Color(243, 156, 18);
    private static final Color SUCCESS_COLOR = new Color(39, 174, 96);
    private static final Color DARK_GRAY = new Color(52, 73, 94);
    private static final Color LIGHT_GRAY = new Color(236, 240, 241);
    
    public static void generate(File outFile, EvidencePackage ev, java.util.List<Heuristics.Finding> findings,
                                PackageReader.Result pkg, Map<String, Geo.Info> geo) throws Exception {
        // Monta na memória: uma falha não deixa um PDF pela metade no disco
        ByteArrayOutputStream pdf = new ByteArrayOutputStream();
        Document doc = new Document(PageSize.A4, 50, 50, 50, 50);
        PdfWriter writer = PdfWriter.getInstance(doc, pdf);
        
        HeaderFooter event = new HeaderFooter();
        writer.setPageEvent(event);
        
        doc.open();
        
        // Cover Page
        addCoverPage(doc, ev);
        doc.newPage();
        
        // Executive Summary
        addExecutiveSummary(doc, ev, findings, pkg);
        doc.newPage();
        
        // Security Findings
        addSecurityFindings(doc, findings);
        doc.newPage();
        
        // Network Analysis
        addNetworkAnalysis(doc, ev, geo);
        doc.newPage();
        
        // Persistence Mechanisms
        addPersistenceMechanisms(doc, ev);
        doc.newPage();
        
        // Process Analysis
        addProcessAnalysis(doc, ev);
        doc.newPage();
        
        // MITRE Mapping
        addMitreMapping(doc, findings);
        
        doc.close();
        java.nio.file.Files.write(outFile.toPath(), pdf.toByteArray());
    }
    
    private static void addCoverPage(Document doc, EvidencePackage ev) throws DocumentException {
        Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 24, PRIMARY_COLOR);
        Font h2Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, DARK_GRAY);
        Font smallFont = FontFactory.getFont(FontFactory.HELVETICA, 8, Color.GRAY);
        
        Paragraph title = new Paragraph("RELATÓRIO DE ANÁLISE FORENSE", titleFont);
        title.setAlignment(Element.ALIGN_CENTER);
        title.setSpacingAfter(20);
        doc.add(title);
        
        Paragraph subtitle = new Paragraph("Digital Forensics & Incident Response", h2Font);
        subtitle.setAlignment(Element.ALIGN_CENTER);
        subtitle.setSpacingAfter(50);
        doc.add(subtitle);
        
        PdfPTable infoTable = new PdfPTable(2);
        infoTable.setWidthPercentage(80);
        infoTable.setSpacingBefore(100);
        infoTable.setSpacingAfter(100);
        
        Font boldFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10);
        Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 10);
        
        addInfoRow(infoTable, "Sistema Analisado:", ev.SystemInfo.Hostname, boldFont, normalFont);
        addInfoRow(infoTable, "Usuário:", ev.SystemInfo.Username, boldFont, normalFont);
        addInfoRow(infoTable, "Sistema Operacional:", ev.SystemInfo.OsVersion, boldFont, normalFont);
        addInfoRow(infoTable, "Coletado como administrador:", ev.SystemInfo.IsElevated ? "Sim" : "Não", boldFont, normalFont);
        addInfoRow(infoTable, "Data da Coleta:", utc(ev.TimestampUtc), boldFont, normalFont);
        addInfoRow(infoTable, "Data do Relatório:", utc(new Date()), boldFont, normalFont);
        
        doc.add(infoTable);
        
        Paragraph footer = new Paragraph("\n\n\n\n\nRELATÓRIO CONFIDENCIAL", smallFont);
        footer.setAlignment(Element.ALIGN_CENTER);
        doc.add(footer);
    }
    
    private static void addExecutiveSummary(Document doc, EvidencePackage ev, java.util.List<Heuristics.Finding> findings,
                                           PackageReader.Result pkg) throws DocumentException {
        Font h1Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, DARK_GRAY);
        Font boldFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10);
        Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 10);
        
        addSectionHeader(doc, "SUMÁRIO EXECUTIVO", h1Font);
        
        String riskLevel = calculateRiskLevel(findings);
        Color riskColor = getRiskColor(riskLevel);
        
        Paragraph risk = new Paragraph("Nível de Risco: ", boldFont);
        Chunk riskChunk = new Chunk(riskLevel, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 14, riskColor));
        risk.add(riskChunk);
        risk.setSpacingAfter(10);
        doc.add(risk);
        
        PdfPTable statsTable = new PdfPTable(2);
        statsTable.setWidthPercentage(100);
        statsTable.setSpacingBefore(10);
        statsTable.setSpacingAfter(20);
        statsTable.setWidths(new int[]{3, 2});
        
        int high = 0, medium = 0, low = 0;
        for (Heuristics.Finding f : findings) {
            if ("High".equals(f.severity)) high++;
            else if ("Medium".equals(f.severity)) medium++;
            else low++;
        }
        
        addStatRow(statsTable, "Achados de Alta Severidade", String.valueOf(high), DANGER_COLOR);
        addStatRow(statsTable, "Achados de Média Severidade", String.valueOf(medium), WARNING_COLOR);
        addStatRow(statsTable, "Achados de Baixa Severidade", String.valueOf(low), SUCCESS_COLOR);
        addStatRow(statsTable, "Total de Processos", String.valueOf(ev.Processes.size()), PRIMARY_COLOR);
        addStatRow(statsTable, "Total de Conexões", String.valueOf(ev.Connections.size()), PRIMARY_COLOR);
        
        doc.add(statsTable);
        
        // Signature Status
        Font h3Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, DARK_GRAY);
        addSubsectionHeader(doc, "Integridade do Pacote", h3Font);
        
        switch (pkg.protection) {
            case ENCRYPTED: addStatus(doc, "Criptografia AES-256-GCM: conteúdo íntegro", SUCCESS_COLOR); break;
            case HMAC: addStatus(doc, "HMAC-SHA256: conteúdo íntegro (pacote sem criptografia)", SUCCESS_COLOR); break;
            default: addStatus(doc, "Sem criptografia e sem HMAC", WARNING_COLOR);
        }
        switch (pkg.signature) {
            case VALID:
                addStatus(doc, "Assinatura digital válida: o pacote não mudou desde que foi assinado", SUCCESS_COLOR);
                addText(doc, "Assinado por: " + pkg.signer);
                addText(doc, "SHA-256 do certificado: " + pkg.fingerprint);
                addText(doc, "A cadeia do certificado não é verificada. Confirme com o responsável que esta impressão digital é a dele.");
                break;
            case INVALID: addStatus(doc, "Assinatura digital INVÁLIDA: não confie neste pacote", DANGER_COLOR); break;
            default: addStatus(doc, "Pacote sem assinatura digital", WARNING_COLOR);
        }

        if (!ev.Limitations.isEmpty()) {
            addSubsectionHeader(doc, "Limitações desta Análise", h3Font);
            for (String limitation : ev.Limitations) addText(doc, "- " + limitation);
        }
    }

    private static void addStatus(Document doc, String text, Color color) throws DocumentException {
        Paragraph p = new Paragraph(pdfText(text), FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10, color));
        p.setSpacingAfter(5);
        doc.add(p);
    }

    private static void addText(Document doc, String text) throws DocumentException {
        Paragraph p = new Paragraph(pdfText(text), FontFactory.getFont(FontFactory.HELVETICA, 9));
        p.setSpacingAfter(3);
        doc.add(p);
    }

    private static void addSecurityFindings(Document doc, java.util.List<Heuristics.Finding> findings) throws DocumentException {
        Font h1Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, DARK_GRAY);
        Font h3Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, DARK_GRAY);
        Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 10);
        Font boldFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10);
        Font monoFont = FontFactory.getFont(FontFactory.COURIER, 8);
        
        addSectionHeader(doc, "ACHADOS DE SEGURANÇA", h1Font);
        
        if (findings.isEmpty()) {
            doc.add(new Paragraph("Nenhum padrão suspeito identificado.", normalFont));
            return;
        }
        
        Map<String, java.util.List<Heuristics.Finding>> grouped = new LinkedHashMap<String, java.util.List<Heuristics.Finding>>();
        grouped.put("High", new ArrayList<Heuristics.Finding>());
        grouped.put("Medium", new ArrayList<Heuristics.Finding>());
        grouped.put("Low", new ArrayList<Heuristics.Finding>());
        
        for (Heuristics.Finding f : findings) {
            grouped.get(f.severity).add(f);
        }
        
        int findingNumber = 1;
        for (Map.Entry<String, java.util.List<Heuristics.Finding>> entry : grouped.entrySet()) {
            if (entry.getValue().isEmpty()) continue;
            
            String severity = entry.getKey();
            Color severityColor = "High".equals(severity) ? DANGER_COLOR : 
                                 "Medium".equals(severity) ? WARNING_COLOR : SUCCESS_COLOR;
            
            Paragraph severityHeader = new Paragraph("\n" + ("High".equals(severity) ? "Severidade Alta" : "Medium".equals(severity) ? "Severidade Média" : "Severidade Baixa"), 
                                                     FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, severityColor));
            severityHeader.setSpacingBefore(10);
            severityHeader.setSpacingAfter(5);
            doc.add(severityHeader);
            
            for (Heuristics.Finding f : entry.getValue()) {
                PdfPTable findingTable = new PdfPTable(1);
                findingTable.setWidthPercentage(100);
                findingTable.setSpacingBefore(5);
                findingTable.setSpacingAfter(5);
                
                PdfPCell headerCell = new PdfPCell();
                headerCell.setBackgroundColor(LIGHT_GRAY);
                headerCell.setPadding(8);
                headerCell.setBorderWidth(0);
                
                Paragraph findingTitle = new Paragraph(String.format("Achado #%d: %s", findingNumber++, f.summary), boldFont);
                headerCell.addElement(findingTitle);
                findingTable.addCell(headerCell);
                
                PdfPCell detailCell = new PdfPCell();
                detailCell.setPadding(8);
                detailCell.setBorderWidth(0);
                detailCell.setBorderColor(LIGHT_GRAY);
                detailCell.setBorder(Rectangle.LEFT | Rectangle.RIGHT | Rectangle.BOTTOM);
                
                Paragraph detail = new Paragraph(pdfText(f.detail), monoFont);
                detail.setSpacingAfter(5);
                detailCell.addElement(detail);
                
                if (f.attackId != null && !f.attackId.isEmpty()) {
                    Paragraph mitre = new Paragraph(
                        String.format("MITRE ATT&CK: %s - %s", f.attackId, safe(f.attackTactic)),
                        FontFactory.getFont(FontFactory.HELVETICA_BOLD, 8, PRIMARY_COLOR)
                    );
                    detailCell.addElement(mitre);
                }
                
                findingTable.addCell(detailCell);
                doc.add(findingTable);
            }
        }
    }
    
    private static void addNetworkAnalysis(Document doc, EvidencePackage ev, Map<String, Geo.Info> geo) throws DocumentException {
        Font h1Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, DARK_GRAY);
        Font h3Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, DARK_GRAY);
        
        addSectionHeader(doc, "ANÁLISE DE REDE", h1Font);
        
        addSubsectionHeader(doc, String.format("Total de Conexões: %d", ev.Connections.size()), h3Font);
        java.util.List<String[]> rows = new ArrayList<>();
        for (ConnectionInfo c : ev.Connections) {
            Geo.Info info = geo.get(c.RemoteAddress);
            String origin = info == null ? "" : String.join(" ", info.host, info.country, info.asn, info.org).trim().replaceAll(" +", " ");
            boolean hasRemote = c.RemoteAddress != null && !c.RemoteAddress.isEmpty() && !"Listen".equals(c.State);
            rows.add(new String[]{String.valueOf(c.Pid), c.ProcessName, c.Protocol + "/" + safe(c.AddressFamily),
                    c.LocalAddress + ":" + c.LocalPort, hasRemote ? c.RemoteAddress + ":" + c.RemotePort : "", c.State, origin});
        }
        addTable(doc, new float[]{0.7f, 1.3f, 1.1f, 1.6f, 1.7f, 1.2f, 1.7f},
                new String[]{"PID", "Processo", "Protocolo", "Local", "Destino", "Estado", "Host, país e ASN"}, rows);
    }

    private static void addPersistenceMechanisms(Document doc, EvidencePackage ev) throws DocumentException {
        addSectionHeader(doc, "MECANISMOS DE PERSISTÊNCIA", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, DARK_GRAY));
        java.util.List<String[]> rows = new ArrayList<>();
        for (RunKeyEntry r : ev.Registry.RunKeys) rows.add(new String[]{r.Hive + "\\" + r.KeyPath, r.Name, r.Value});
        addList(doc, "Chaves Run e RunOnce", new float[]{2f, 1.3f, 3f}, new String[]{"Chave", "Nome", "Valor"}, rows);

        rows = new ArrayList<>();
        for (StartupItem i : ev.StartupItems) rows.add(new String[]{i.Scope, i.Path});
        addList(doc, "Pastas de Inicialização", new float[]{1f, 4f}, new String[]{"Escopo", "Arquivo"}, rows);

        rows = new ArrayList<>();
        for (WmiSubscription w : ev.WmiSubscriptions)
            rows.add(new String[]{w.ConsumerName, w.ConsumerType, w.FilterQuery, (safe(w.CommandLine) + " " + safe(w.ScriptText)).replace("- -", "-")});
        addList(doc, "Assinaturas WMI", new float[]{1.3f, 1.5f, 2f, 2f}, new String[]{"Consumidor", "Tipo", "Filtro", "Comando ou script"}, rows);

        rows = new ArrayList<>();
        for (IfeoEntry i : ev.IfeoEntries) rows.add(new String[]{i.ExeName, i.Debugger, i.GlobalFlag});
        addList(doc, "IFEO", new float[]{1.5f, 3f, 1f}, new String[]{"Executável", "Debugger", "GlobalFlag"}, rows);

        rows = new ArrayList<>();
        if (!"-".equals(safe(ev.AppInit.AppInitDlls)) || ev.AppInit.LoadAppInitDlls)
            rows.add(new String[]{ev.AppInit.AppInitDlls, ev.AppInit.LoadAppInitDlls ? "Sim" : "Não", ev.AppInit.RequireSignedAppInitDlls ? "Sim" : "Não"});
        addList(doc, "AppInit_DLLs", new float[]{3f, 1f, 1f}, new String[]{"DLLs", "Habilitado", "Exige assinatura"}, rows);

        rows = new ArrayList<>();
        for (ServiceEntry i : ev.Registry.Services) if (i.StartType == 2) rows.add(new String[]{i.Name, i.ImagePath});
        addList(doc, "Serviços Automáticos, de " + ev.Registry.Services.size() + " serviços e drivers", new float[]{1.5f, 3.5f}, new String[]{"Nome", "Executável"}, rows);

        rows = new ArrayList<>();
        for (ScheduledTaskEntry t : ev.ScheduledTasks) {
            String command = (safe(t.ExecPath) + " " + (t.Arguments == null ? "" : t.Arguments)).trim();
            rows.add(new String[]{t.TaskPath, t.Enabled ? "Ativada" : "Desativada", "-".equals(command) ? "(componente COM)" : command});
        }
        addList(doc, "Tarefas Agendadas", new float[]{2.2f, 1f, 3f}, new String[]{"Tarefa", "Status", "Comando"}, rows);
    }

    private static void addProcessAnalysis(Document doc, EvidencePackage ev) throws DocumentException {
        addSectionHeader(doc, "ANÁLISE DE PROCESSOS", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, DARK_GRAY));
        java.util.List<String[]> rows = new ArrayList<>();
        for (ProcessInfo p : ev.Processes)
            rows.add(new String[]{String.valueOf(p.Pid), String.valueOf(p.ParentPid), p.Name, p.Path, Heuristics.signature(p)});
        addList(doc, "Processos", new float[]{0.7f, 0.7f, 1.6f, 3.2f, 1.1f}, new String[]{"PID", "PID pai", "Nome", "Caminho", "Assinatura"}, rows);
    }

    private static void addMitreMapping(Document doc, java.util.List<Heuristics.Finding> findings) throws DocumentException {
        Font h1Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, DARK_GRAY);
        Font h3Font = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, DARK_GRAY);
        Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 10);
        
        addSectionHeader(doc, "MAPEAMENTO MITRE ATT&CK", h1Font);
        
        Map<String, java.util.List<String>> tacticsMap = new LinkedHashMap<String, java.util.List<String>>();
        
        for (Heuristics.Finding f : findings) {
            if (f.attackTactic != null && !f.attackTactic.isEmpty()) {
                if (!tacticsMap.containsKey(f.attackTactic)) {
                    tacticsMap.put(f.attackTactic, new ArrayList<String>());
                }
                String technique = String.format("%s - %s", safe(f.attackId), f.summary);
                if (!tacticsMap.get(f.attackTactic).contains(technique)) {
                    tacticsMap.get(f.attackTactic).add(technique);
                }
            }
        }
        
        if (tacticsMap.isEmpty()) {
            doc.add(new Paragraph("Nenhuma técnica MITRE ATT&CK mapeada.", normalFont));
            return;
        }
        
        for (Map.Entry<String, java.util.List<String>> entry : tacticsMap.entrySet()) {
            Paragraph tacticHeader = new Paragraph("\n" + entry.getKey(), h3Font);
            tacticHeader.setSpacingBefore(10);
            tacticHeader.setSpacingAfter(5);
            doc.add(tacticHeader);
            
            com.lowagie.text.List list = new com.lowagie.text.List(com.lowagie.text.List.UNORDERED);
            list.setListSymbol("*");
            list.setIndentationLeft(20);
            
            for (String technique : entry.getValue()) {
                list.add(new ListItem(technique, normalFont));
            }
            
            doc.add(list);
        }
    }
    
    // Helper methods
    private static void addSectionHeader(Document doc, String text, Font font) throws DocumentException {
        Paragraph header = new Paragraph(text, font);
        header.setSpacingBefore(5);
        header.setSpacingAfter(10);
        doc.add(header);
        
        PdfPTable line = new PdfPTable(1);
        line.setWidthPercentage(100);
        line.setSpacingAfter(15);
        PdfPCell cell = new PdfPCell();
        cell.setBackgroundColor(PRIMARY_COLOR);
        cell.setFixedHeight(2);
        cell.setBorder(0);
        line.addCell(cell);
        doc.add(line);
    }
    
    private static void addSubsectionHeader(Document doc, String text, Font font) throws DocumentException {
        Paragraph header = new Paragraph(text, font);
        header.setSpacingBefore(10);
        header.setSpacingAfter(5);
        doc.add(header);
    }
    
    /** Subtítulo com a contagem e todas as linhas, ou "Nenhum item". */
    private static void addList(Document doc, String title, float[] widths, String[] headers, java.util.List<String[]> rows) throws DocumentException {
        addSubsectionHeader(doc, title + " (" + rows.size() + ")", FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, DARK_GRAY));
        if (rows.isEmpty()) addText(doc, "Nenhum item.");
        else addTable(doc, widths, headers, rows);
    }

    private static void addTable(Document doc, float[] widths, String[] headers, java.util.List<String[]> rows) throws DocumentException {
        PdfPTable table = new PdfPTable(widths);
        table.setWidthPercentage(100);
        table.setSpacingBefore(10);
        table.setSpacingAfter(15);
        table.setHeaderRows(1);
        for (String header : headers) addTableHeader(table, header);
        Font font = FontFactory.getFont(FontFactory.COURIER, 7);
        for (String[] row : rows) for (String cell : row) addTableCell(table, safe(cell), font);
        doc.add(table);
    }

    private static void addInfoRow(PdfPTable table, String label, String value, Font boldFont, Font normalFont) {
        PdfPCell labelCell = new PdfPCell(new Phrase(label, boldFont));
        labelCell.setBackgroundColor(LIGHT_GRAY);
        labelCell.setPadding(8);
        labelCell.setBorder(0);
        table.addCell(labelCell);
        
        PdfPCell valueCell = new PdfPCell(new Phrase(pdfText(safe(value)), normalFont));
        valueCell.setPadding(8);
        valueCell.setBorder(0);
        table.addCell(valueCell);
    }
    
    private static void addStatRow(PdfPTable table, String label, String value, Color color) {
        Font normalFont = FontFactory.getFont(FontFactory.HELVETICA, 10);
        
        PdfPCell labelCell = new PdfPCell(new Phrase(label, normalFont));
        labelCell.setPadding(8);
        labelCell.setBorderColor(LIGHT_GRAY);
        table.addCell(labelCell);
        
        PdfPCell valueCell = new PdfPCell(new Phrase(value, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10, color)));
        valueCell.setPadding(8);
        valueCell.setBorderColor(LIGHT_GRAY);
        valueCell.setHorizontalAlignment(Element.ALIGN_CENTER);
        table.addCell(valueCell);
    }
    
    private static void addTableHeader(PdfPTable table, String text) {
        PdfPCell header = new PdfPCell(new Phrase(text, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, Color.WHITE)));
        header.setBackgroundColor(DARK_GRAY);
        header.setPadding(5);
        header.setHorizontalAlignment(Element.ALIGN_CENTER);
        table.addCell(header);
    }
    
    private static void addTableCell(PdfPTable table, String text, Font font) {
        PdfPCell cell = new PdfPCell(new Phrase(pdfText(text), font));
        cell.setPadding(4);
        cell.setBorderColor(LIGHT_GRAY);
        table.addCell(cell);
    }
    
    private static String calculateRiskLevel(java.util.List<Heuristics.Finding> findings) {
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
    
    private static Color getRiskColor(String level) {
        switch (level) {
            case "CRÍTICO": return DANGER_COLOR;
            case "ALTO": return new Color(230, 126, 34);
            case "MÉDIO": return WARNING_COLOR;
            default: return SUCCESS_COLOR;
        }
    }
    
    private static String utc(Date date) {
        if (date == null) return "não informada";
        SimpleDateFormat format = new SimpleDateFormat("dd/MM/yyyy HH:mm:ss 'UTC'");
        format.setTimeZone(TimeZone.getTimeZone("UTC"));
        return format.format(date);
    }

    /** As fontes do PDF só têm caracteres ocidentais; os demais sairiam em branco e esconderiam evidência. */
    static String pdfText(String s) {
        var encoder = java.nio.charset.Charset.forName("windows-1252").newEncoder();
        StringBuilder out = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            boolean printable = c >= ' ' && encoder.canEncode(c) || c == '\n';
            out.append(printable ? String.valueOf(c) : String.format("\\u%04X", (int) c));
        }
        return out.toString();
    }

    private static String safe(String s) {
        return s == null || s.isEmpty() ? "-" : s;
    }
    
    static class HeaderFooter extends PdfPageEventHelper {
        @Override
        public void onEndPage(PdfWriter writer, Document document) {
            Font smallFont = FontFactory.getFont(FontFactory.HELVETICA, 8, Color.GRAY);
            PdfContentByte cb = writer.getDirectContent();
            
            Phrase header = new Phrase("DFIR Forensic Analysis Report - CONFIDENCIAL", smallFont);
            ColumnText.showTextAligned(cb, Element.ALIGN_CENTER,
                    header,
                    (document.right() - document.left()) / 2 + document.leftMargin(),
                    document.top() + 20, 0);
            
            Phrase footer = new Phrase(String.format("Página %d", writer.getPageNumber()), smallFont);
            ColumnText.showTextAligned(cb, Element.ALIGN_CENTER,
                    footer,
                    (document.right() - document.left()) / 2 + document.leftMargin(),
                    document.bottom() - 20, 0);
        }
    }
}

