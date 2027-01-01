package com.dfir.analyzer;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

public class HeuristicsTest {
    private final EvidencePackage ev = evidence();

    static EvidencePackage evidence() {
        EvidencePackage ev = new EvidencePackage();
        ev.SystemInfo = new SystemInfo();
        ev.Limitations = new java.util.ArrayList<>();
        ev.normalize();
        return ev;
    }

    private String findings() {
        return Heuristics.analyze(ev).stream().map(f -> f.severity + "|" + f.summary + "|" + f.attackId).collect(Collectors.joining("\n"));
    }

    private void connect(int pid, String remote, int port, String state) {
        ConnectionInfo c = new ConnectionInfo();
        c.Pid = pid; c.Protocol = "TCP"; c.RemoteAddress = remote; c.RemotePort = port; c.State = state;
        ev.Connections.add(c);
    }

    private ProcessInfo process(int pid, String signature) {
        ProcessInfo p = new ProcessInfo();
        p.Pid = pid; p.Name = "p.exe"; p.Path = "C:\\p" + signature + ".exe"; p.SignatureStatus = signature;
        ev.Processes.add(p);
        return p;
    }

    @Test
    void listenersAndLocalAddressesAreNotExternal() {
        process(10, "Valid");
        for (String ip : List.of("0.0.0.0", "::", "127.0.0.1", "::1", "10.1.1.1", "172.16.0.1", "192.168.0.1", "169.254.1.1",
                "fe80::1%12", "fd00::1", "100.64.0.1", "224.0.0.1", "255.255.255.255", "::ffff:192.168.0.1", "", "example.com"))
            connect(10, ip, 99, "Established");
        connect(10, "8.8.8.8", 99, "Listen");
        assertEquals("", findings());
    }

    @Test
    void externalConnectionDependsOnPortAndSignature() {
        process(10, "NotSigned");
        process(11, "Valid");
        connect(10, "8.8.8.8", 4444, "Established");
        connect(11, "2001:4860:4860::8888", 4444, "Established");
        connect(11, "8.8.8.8", 443, "Established");
        String f = findings();
        assertTrue(f.contains("High|Processo sem janela conectado a um IP externo em porta incomum|T1571"), f);
        assertTrue(f.contains("Medium|Conexão externa em porta incomum|T1571"), f);
        assertEquals(3, f.split("\n").length, f); // Os dois acima e o binário não assinado
    }

    @Test
    void repeatedDestination() {
        for (int i = 0; i < 5; i++) { connect(10, "8.8.8.8", 443, "Established"); connect(10, "0.0.0.0", 0, "Listen"); }
        assertEquals("Low|Várias conexões simultâneas para o mesmo destino|T1071", findings());
    }

    @Test
    void persistenceUsesCurrentAttackIds() {
        RunKeyEntry run = new RunKeyEntry(); run.Value = "\"C:\\Users\\u\\AppData\\evil.exe\""; ev.Registry.RunKeys.add(run);
        ScheduledTaskEntry task = new ScheduledTaskEntry(); task.Enabled = true; task.ExecPath = "cmd.exe"; task.Arguments = "/c %TEMP%\\a.bat"; ev.ScheduledTasks.add(task);
        StartupItem item = new StartupItem(); item.Path = "C:\\Users\\u\\x.lnk"; item.IsLink = true; ev.StartupItems.add(item);
        WmiSubscription wmi = new WmiSubscription(); wmi.ConsumerType = "CommandLineEventConsumer"; wmi.CommandLine = "evil.exe"; ev.WmiSubscriptions.add(wmi);
        WmiSubscription log = new WmiSubscription(); log.ConsumerType = "NTEventLogEventConsumer"; ev.WmiSubscriptions.add(log);
        IfeoEntry ifeo = new IfeoEntry(); ifeo.ExeName = "sethc.exe"; ifeo.Debugger = "cmd.exe"; ev.IfeoEntries.add(ifeo);
        ev.AppInit.LoadAppInitDlls = true; ev.AppInit.AppInitDlls = "C:\\Users\\u\\evil.dll";
        ServiceEntry service = new ServiceEntry(); service.StartType = 2; service.ImagePath = "C:\\Windows\\Temp\\s.exe"; ev.Registry.Services.add(service);
        assertEquals(String.join("\n",
                "Medium|Chave Run aponta para pasta de usuário|T1547.001",
                "Low|Atalho na pasta de inicialização|T1547.001",
                "Medium|Tarefa agendada usa pasta de usuário|T1053.005",
                "High|Assinatura WMI executa comando ou script|T1546.003",
                "High|IFEO troca o programa executado|T1546.012",
                "High|AppInit_DLLs habilitado|T1546.010",
                "High|Serviço automático em pasta de usuário|T1543.003"), findings());
    }

    @Test
    void similarNamesAreNotUserFolders() {
        RunKeyEntry run = new RunKeyEntry(); run.Value = "C:\\Program Files\\Template Attempt\\node.json.exe"; ev.Registry.RunKeys.add(run);
        ServiceEntry service = new ServiceEntry(); service.StartType = 2; service.ImagePath = "C:\\Windows\\system32\\svchost.exe -k temperature"; ev.Registry.Services.add(service);
        assertEquals("", findings());
    }

    @Test
    void processFindings() {
        process(1000, "Valid").IsHiddenCandidate = true;
        process(1004, "NotSigned");
        process(1008, "NotSigned");
        process(1012, "Unknown");
        process(1016, "Invalid");
        process(1020, "Valid").CommandLine = "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0A";
        process(1024, "Valid").CommandLine = "\"C:\\Windows\\powershell.exe\" -File C:\\x.ps1";
        assertEquals(String.join("\n",
                "High|Processo ausente da lista do sistema|T1014",
                "Medium|PowerShell codificado, oculto ou baixando conteúdo|T1059.001",
                "Low|PowerShell em execução|T1059.001",
                "Low|Binário não assinado|",
                "Medium|Binário com assinatura inválida|T1036.001"), findings());
    }

    @Test
    void oldCollectorDataIsNotTrusted() {
        EvidencePackage old = new EvidencePackage();
        ProcessInfo ghost = new ProcessInfo(); ghost.Name = "(desconhecido)"; ghost.IsHiddenCandidate = true;
        ProcessInfo real = new ProcessInfo(); real.Name = "cmd"; real.Path = "C:\\cmd.exe"; real.IsHiddenCandidate = true;
        old.Processes = new java.util.ArrayList<>(List.of(ghost, real));
        old.normalize();
        assertEquals(1, old.Processes.size());
        assertTrue(Heuristics.analyze(old).isEmpty());
        assertEquals(1, old.Limitations.size());
    }
}
