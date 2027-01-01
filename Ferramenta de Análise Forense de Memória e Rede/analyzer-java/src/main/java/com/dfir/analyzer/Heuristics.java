package com.dfir.analyzer;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Heuristics {
    public static class Finding {
        public String severity; // High/Medium/Low
        public String summary;
        public String detail;
        public String attackId; // Técnica do MITRE ATT&CK; vazio quando não há uma que se aplique
        public String attackTactic;
        // Ligam o achado às evidências na saída --json; não entram na exportação de IOCs
        public transient String file;
        public transient Integer pid;

        Finding about(String file, Integer pid) {
            this.file = file;
            this.pid = pid;
            return this;
        }
    }

    // Lugares em que um programa pode se instalar sem ser administrador
    private static final Pattern USER_FOLDER = Pattern.compile(
            "\\\\(users|appdata|temp|tmp)\\\\|%(appdata|localappdata|temp|tmp|userprofile|public)%", Pattern.CASE_INSENSITIVE);
    private static final Pattern SCRIPT = Pattern.compile(
            "\\.(bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1)(?![\\w.])", Pattern.CASE_INSENSITIVE);
    private static final Pattern POWERSHELL = Pattern.compile("\\b(powershell|pwsh)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern POWERSHELL_EVASION = Pattern.compile(
            "\\s[-/](e|ec|en|enc\\w*)\\s+[a-z0-9+/=]{16,}|\\s[-/]w(in\\w*)?\\s+(hidden|1)\\b|downloadstring|downloadfile|frombase64string|\\biex\\b|invoke-expression",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern FILE = Pattern.compile(
            "\"([a-z]:\\\\[^\"]+)\"|([a-z]:\\\\[^\"*?<>|]*?\\.(?:exe|dll|com|scr|bat|cmd|jse?|vb[se]|wsf|hta|ps1|lnk))(?![\\w.])", Pattern.CASE_INSENSITIVE);
    private static final int SAME_DESTINATION_LIMIT = 5;

    public static List<Finding> analyze(EvidencePackage ev) {
        List<Finding> out = new ArrayList<>();
        connections(ev, out);
        persistence(ev, out);
        processes(ev, out);
        return out;
    }

    private static void connections(EvidencePackage ev, List<Finding> out) {
        Map<Integer, ProcessInfo> processes = new HashMap<>();
        for (ProcessInfo p : ev.Processes) processes.put(p.Pid, p);

        Map<String, Integer> sameDestination = new LinkedHashMap<>();
        for (ConnectionInfo c : ev.Connections) {
            if (!"TCP".equals(c.Protocol) || "Listen".equals(c.State) || !IpAddresses.isExternal(c.RemoteAddress)) continue;
            String who = String.format("PID %d (%s)", c.Pid, text(c.ProcessName));
            String target = (c.RemoteAddress.contains(":") ? "[" + c.RemoteAddress + "]" : c.RemoteAddress) + ":" + c.RemotePort;
            sameDestination.merge(who + " => " + target, 1, Integer::sum);

            if (isWebPort(c.RemotePort)) continue;
            ProcessInfo p = processes.get(c.Pid);
            boolean trusted = p != null && "Valid".equals(p.SignatureStatus);
            if (p != null && p.Pid > 4 && !p.HasWindow && !trusted) {
                out.add(f("High", "Processo sem janela conectado a um IP externo em porta incomum",
                        who + " => " + target + ", assinatura: " + signature(p), "T1571", "Command and Control").about(p.Path, c.Pid));
            } else {
                out.add(f("Medium", "Conexão externa em porta incomum", who + " => " + target, "T1571", "Command and Control").about(p == null ? null : p.Path, c.Pid));
            }
        }
        for (Map.Entry<String, Integer> e : sameDestination.entrySet()) {
            if (e.getValue() < SAME_DESTINATION_LIMIT) continue;
            // Navegadores abrem várias conexões web para o mesmo servidor
            boolean web = e.getKey().endsWith(":443") || e.getKey().endsWith(":80");
            out.add(f(web ? "Low" : "Medium", "Várias conexões simultâneas para o mesmo destino",
                    e.getKey() + " (" + e.getValue() + " conexões)", "T1071", "Command and Control"));
        }
    }

    private static void persistence(EvidencePackage ev, List<Finding> out) {
        for (RunKeyEntry r : ev.Registry.RunKeys) {
            String detail = String.format("%s\\%s: %s = %s", r.Hive, r.KeyPath, text(r.Name), text(r.Value));
            if (inUserFolder(r.Value))
                out.add(f("Medium", "Chave Run aponta para pasta de usuário", detail, "T1547.001", "Persistence").about(file(r.Value), null));
            else if (isScript(r.Value))
                out.add(f("Low", "Chave Run executa script", detail, "T1547.001", "Persistence").about(file(r.Value), null));
        }

        for (StartupItem s : ev.StartupItems) {
            String detail = s.Scope + " => " + s.Path;
            out.add((s.IsLink
                    ? f("Low", "Atalho na pasta de inicialização", detail, "T1547.001", "Persistence")
                    : f("Medium", "Arquivo na pasta de inicialização", detail, "T1547.001", "Persistence")).about(s.Path, null));
        }

        for (ScheduledTaskEntry t : ev.ScheduledTasks) {
            String command = text(t.ExecPath) + " " + text(t.Arguments);
            String detail = t.TaskPath + " => " + command.trim() + (t.Enabled ? "" : " (desativada)");
            if (inUserFolder(command))
                out.add(f(t.Enabled ? "Medium" : "Low", "Tarefa agendada usa pasta de usuário", detail, "T1053.005", "Persistence").about(file(command), null));
            else if (isScript(command))
                out.add(f("Low", "Tarefa agendada executa script", detail, "T1053.005", "Persistence").about(file(command), null));
        }

        for (WmiSubscription w : ev.WmiSubscriptions) {
            // Os demais tipos só gravam logs ou enviam e-mail
            if (!"CommandLineEventConsumer".equals(w.ConsumerType) && !"ActiveScriptEventConsumer".equals(w.ConsumerType)) continue;
            String payload = text(w.CommandLine).isBlank() ? text(w.ScriptText) : w.CommandLine;
            out.add(f("High", "Assinatura WMI executa comando ou script",
                    String.format("%s (%s), filtro %s: %s", w.ConsumerName, w.ConsumerType, w.FilterName, shorten(payload)),
                    "T1546.003", "Persistence").about(file(payload), null));
        }

        for (IfeoEntry e : ev.IfeoEntries)
            if (!text(e.Debugger).isBlank())
                out.add(f("High", "IFEO troca o programa executado", e.ExeName + " => " + e.Debugger, "T1546.012", "Persistence").about(file(e.Debugger), null));

        if (ev.AppInit.LoadAppInitDlls && !text(ev.AppInit.AppInitDlls).isBlank())
            out.add(f(inUserFolder(ev.AppInit.AppInitDlls) ? "High" : "Medium", "AppInit_DLLs habilitado",
                    "DLLs: " + ev.AppInit.AppInitDlls, "T1546.010", "Persistence").about(file(ev.AppInit.AppInitDlls), null));

        for (ServiceEntry s : ev.Registry.Services)
            if (s.StartType == 2 && inUserFolder(s.ImagePath))
                out.add(f("High", "Serviço automático em pasta de usuário", s.Name + " => " + s.ImagePath, "T1543.003", "Persistence").about(file(s.ImagePath), null));
    }

    private static void processes(EvidencePackage ev, List<Finding> out) {
        Map<String, List<ProcessInfo>> byFile = new LinkedHashMap<>();
        for (ProcessInfo p : ev.Processes) {
            if (p.IsHiddenCandidate)
                out.add(f("High", "Processo ausente da lista do sistema",
                        String.format("PID %d (%s) caminho: %s", p.Pid, p.Name, text(p.Path)), "T1014", "Defense Evasion").about(p.Path, p.Pid));

            String cmd = text(p.CommandLine);
            if (POWERSHELL.matcher(cmd).find()) {
                boolean evasive = POWERSHELL_EVASION.matcher(cmd).find();
                out.add(f(evasive ? "Medium" : "Low",
                        evasive ? "PowerShell codificado, oculto ou baixando conteúdo" : "PowerShell em execução",
                        String.format("PID %d (%s): %s", p.Pid, p.Name, shorten(cmd)), "T1059.001", "Execution").about(p.Path, p.Pid));
            }
            if (p.Path != null) byFile.computeIfAbsent(p.Path, k -> new ArrayList<>()).add(p);
        }

        // Um achado por arquivo, e não por processo
        for (Map.Entry<String, List<ProcessInfo>> e : byFile.entrySet()) {
            ProcessInfo p = e.getValue().get(0);
            StringJoiner pids = new StringJoiner(", ");
            for (ProcessInfo x : e.getValue()) pids.add(String.valueOf(x.Pid));
            String detail = String.format("%s (PID %s) SHA-256: %s", e.getKey(), pids, text(p.Sha256).isEmpty() ? "-" : p.Sha256);
            if ("NotSigned".equals(p.SignatureStatus))
                out.add(f("Low", "Binário não assinado", detail, "", "").about(p.Path, p.Pid));
            else if ("Invalid".equals(p.SignatureStatus))
                out.add(f("Medium", "Binário com assinatura inválida", detail, "T1036.001", "Defense Evasion").about(p.Path, p.Pid));
        }
    }

    static String signature(ProcessInfo p) {
        switch (text(p.SignatureStatus)) {
            case "Valid": return "válida";
            case "NotSigned": return "não assinado";
            case "Invalid": return "inválida";
            default: return "não verificada";
        }
    }

    /** O primeiro arquivo citado em um comando, ou null. */
    static String file(String command) {
        Matcher m = FILE.matcher(text(command).replace('/', '\\'));
        return !m.find() ? null : m.group(1) != null ? m.group(1) : m.group(2);
    }

    private static boolean isWebPort(int port) { return port == 80 || port == 443; }
    private static boolean inUserFolder(String s) { return USER_FOLDER.matcher(text(s).replace('/', '\\')).find(); }
    private static boolean isScript(String s) { return SCRIPT.matcher(text(s)).find(); }
    private static String shorten(String s) { return s.length() <= 600 ? s : s.substring(0, 600) + "... (cortado)"; }
    private static String text(String s) { return s == null ? "" : s; }

    private static Finding f(String severity, String summary, String detail, String attackId, String tactic) {
        Finding g = new Finding();
        g.severity = severity;
        g.summary = summary;
        g.detail = detail;
        g.attackId = attackId;
        g.attackTactic = tactic;
        return g;
    }
}
