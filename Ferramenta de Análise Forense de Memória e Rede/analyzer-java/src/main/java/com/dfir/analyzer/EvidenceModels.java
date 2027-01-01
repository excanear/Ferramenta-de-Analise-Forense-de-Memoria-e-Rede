package com.dfir.analyzer;

import java.util.*;

class EvidencePackage {
    Date TimestampUtc;
    SystemInfo SystemInfo;
    List<ProcessInfo> Processes;
    List<ConnectionInfo> Connections;
    RegistryInfo Registry;
    List<ScheduledTaskEntry> ScheduledTasks;
    List<WmiSubscription> WmiSubscriptions;
    List<StartupItem> StartupItems;
    List<IfeoEntry> IfeoEntries;
    AppInitInfo AppInit;
    List<String> Limitations; // Ausente nos pacotes do coletor 1.0

    /** Troca listas ausentes por vazias e descarta dados que o coletor 1.0 gravava errado. */
    void normalize() {
        boolean fromVersion10 = Limitations == null;
        Processes = list(Processes);
        Connections = list(Connections);
        ScheduledTasks = list(ScheduledTasks);
        WmiSubscriptions = list(WmiSubscriptions);
        StartupItems = list(StartupItems);
        IfeoEntries = list(IfeoEntries);
        Limitations = list(Limitations);
        if (Registry == null) Registry = new RegistryInfo();
        Registry.RunKeys = list(Registry.RunKeys);
        Registry.Services = list(Registry.Services);
        if (AppInit == null) AppInit = new AppInitInfo();

        if (fromVersion10) {
            Processes.removeIf(p -> "(desconhecido)".equals(p.Name));
            for (ProcessInfo p : Processes) p.IsHiddenCandidate = false;
            Limitations.add("Pacote do coletor 1.0: processos ocultos e assinaturas de binários foram ignorados, porque aquela versão os registrava errado.");
        }
    }

    private static <T> List<T> list(List<T> items) { return items == null ? new ArrayList<>() : items; }
}

class SystemInfo { String Hostname; String Username; String OsVersion; boolean IsElevated; }

class ProcessInfo { int Pid; String Name; String Path; boolean HasWindow; boolean IsHiddenCandidate; int ParentPid; String CommandLine; String Sha256; boolean IsSigned; String SignatureStatus; String Publisher; }

class ConnectionInfo { int Pid; String ProcessName; String Protocol; String LocalAddress; int LocalPort; String RemoteAddress; int RemotePort; String State; String AddressFamily; }

class RegistryInfo { List<RunKeyEntry> RunKeys; List<ServiceEntry> Services; }

class RunKeyEntry { String Hive; String KeyPath; String Name; String Value; }

class ServiceEntry { String Name; String ImagePath; int StartType; }

class ScheduledTaskEntry { String TaskPath; String Name; boolean Enabled; String ExecPath; String Arguments; }

class WmiSubscription { String FilterName; String FilterQuery; String ConsumerName; String ConsumerType; String CommandLine; String ScriptText; }

class StartupItem { String Scope; String Path; boolean IsLink; }

class IfeoEntry { String ExeName; String Debugger; String GlobalFlag; }

class AppInitInfo { String AppInitDlls; boolean LoadAppInitDlls; boolean RequireSignedAppInitDlls; }
