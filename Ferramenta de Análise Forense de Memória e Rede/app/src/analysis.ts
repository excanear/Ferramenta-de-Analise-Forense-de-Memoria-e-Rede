import type { Stage } from './collection';
import { formatUtc } from './collection';

/** Saída do analisador com --json. O Gson omite campos nulos, por isso quase tudo é opcional. */
export type Severity = 'High' | 'Medium' | 'Low';
export interface Finding {
  id: number; severity: Severity; summary: string; detail: string; attackId: string; attackTactic: string; file?: string; pid?: number;
}
export interface Process {
  Pid: number; ParentPid: number; Name?: string; Path?: string; CommandLine?: string; HasWindow: boolean; IsHiddenCandidate: boolean;
  Sha256?: string; SignatureStatus?: string; Publisher?: string;
}
export interface Connection {
  Pid: number; ProcessName?: string; Protocol?: string; LocalAddress?: string; LocalPort: number; RemoteAddress?: string; RemotePort: number; State?: string;
}
export interface GeoInfo { host: string; country: string; asn: string; org: string }
export interface Evidence {
  TimestampUtc?: string;
  SystemInfo: { Hostname?: string; Username?: string; OsVersion?: string; IsElevated: boolean };
  Processes: Process[];
  Connections: Connection[];
  Registry: {
    RunKeys: { Hive?: string; KeyPath?: string; Name?: string; Value?: string }[];
    Services: { Name?: string; ImagePath?: string; StartType: number }[];
  };
  ScheduledTasks: { TaskPath?: string; Name?: string; Enabled: boolean; ExecPath?: string; Arguments?: string }[];
  WmiSubscriptions: { FilterName?: string; FilterQuery?: string; ConsumerName?: string; ConsumerType?: string; CommandLine?: string; ScriptText?: string }[];
  StartupItems: { Scope?: string; Path?: string; IsLink: boolean }[];
  IfeoEntries: { ExeName?: string; Debugger?: string; GlobalFlag?: string }[];
  AppInit: { AppInitDlls?: string; LoadAppInitDlls: boolean };
  Limitations: string[];
}
export interface Analysis {
  geo: Record<string, GeoInfo>;
  analyzedAt: string;
  risk: string;
  package: { version: number; protection: 'NONE' | 'ENCRYPTED' | 'HMAC'; signature: 'ABSENT' | 'VALID' | 'INVALID'; signer?: string; fingerprint?: string };
  findings: Finding[];
  evidence: Evidence;
}

export const severityLabel: Record<Severity, string> = { High: 'Alta', Medium: 'Média', Low: 'Baixa' };
export const severityOrder: Severity[] = ['High', 'Medium', 'Low'];
export const bySeverity = (a: Finding, b: Finding) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity);

const tactics: Record<string, string> = {
  Persistence: 'Persistência', 'Command and Control': 'Comando e controle', Execution: 'Execução', 'Defense Evasion': 'Evasão de defesas', '': 'Sem técnica associada',
};
export const tacticLabel = (tactic: string) => tactics[tactic] ?? tactic;

/** O nível vem do analisador, para a tela e o laudo nunca discordarem. */
export function riskOf(level: string): { label: string; severity: Severity } {
  const severity = level === 'CRÍTICO' || level === 'ALTO' ? 'High' : level === 'MÉDIO' ? 'Medium' : 'Low';
  return { label: `Risco ${level.toLowerCase()}`, severity };
}

/** Arquivos citados em mais de um achado. Os do próprio Windows ficam fora: o PowerShell se repete sem ser o culpado. */
export function repeatedFiles(findings: Finding[]): [string, Finding[]][] {
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    if (!f.file || /^[a-z]:\\windows\\(system32|syswow64|explorer)/i.test(f.file)) continue;
    const key = f.file.toLowerCase();
    const group = groups.get(key);
    if (group) group.push(f); else groups.set(key, [f]);
  }
  return [...groups.values()].filter((g) => g.length > 1).sort((a, b) => b.length - a.length || bySeverity(a[0], b[0])).map((g) => [g[0].file!, g]);
}

/** Do mais antigo ao próprio processo. Um PID reutilizado pode formar um ciclo; nesse caso, para. */
export function lineage(processes: Map<number, Process>, pid: number): Process[] {
  const chain: Process[] = [];
  for (let p = processes.get(pid); p && !chain.includes(p) && chain.length < 12; p = processes.get(p.ParentPid)) chain.unshift(p);
  return chain;
}

export interface Row<T> { id: string; item: T; level: number; children: number; finding?: Finding }

/** Processos em ordem de árvore. Todo processo aparece uma vez, mesmo com pai ausente ou em ciclo. */
export function processTree(processes: Process[], closed: ReadonlySet<number>, finding: (p: Process) => Finding | undefined): Row<Process>[] {
  const pids = new Set(processes.map((p) => p.Pid));
  const position = new Map(processes.map((p, i) => [p, i]));
  const children = new Map<number, Process[]>();
  const roots: Process[] = [];
  for (const p of processes) {
    if (p.ParentPid === p.Pid || !pids.has(p.ParentPid)) roots.push(p);
    else if (children.has(p.ParentPid)) children.get(p.ParentPid)!.push(p);
    else children.set(p.ParentPid, [p]);
  }
  const rows: Row<Process>[] = [];
  const seen = new Set<Process>();
  const visit = (root: Process) => {
    const stack: [Process, number, boolean][] = [[root, 0, true]];
    while (stack.length) {
      const [p, level, visible] = stack.pop()!;
      if (seen.has(p)) continue;
      seen.add(p);
      const below = children.get(p.Pid) ?? [];
      if (visible) rows.push({ id: `p${position.get(p)}`, item: p, level, children: below.length, finding: finding(p) });
      for (let i = below.length - 1; i >= 0; i--) stack.push([below[i], level + 1, visible && !closed.has(p.Pid)]);
    }
  };
  roots.forEach(visit);
  processes.forEach((p) => { if (!seen.has(p)) visit(p); });
  return rows;
}

export interface Persistence { type: string; name: string; command: string; state: string; where: string; detail: string }
const startTypes = ['Inicialização do sistema', 'Sistema', 'Automático', 'Manual', 'Desativado'];

/** Tudo o que pode iniciar sozinho, em uma lista só. O detail repete o texto do achado e serve para ligar os dois. */
export function persistence(ev: Evidence): Persistence[] {
  const t = (s?: string) => s ?? '';
  const appInit = t(ev.AppInit.AppInitDlls);
  return [
    ...ev.Registry.RunKeys.map((r) => ({ type: 'Chave Run', name: t(r.Name), command: t(r.Value), state: '', where: `${t(r.Hive)}\\${t(r.KeyPath)}`, detail: `${t(r.Hive)}\\${t(r.KeyPath)}: ${t(r.Name)} = ${t(r.Value)}` })),
    ...ev.Registry.Services.map((s) => ({ type: 'Serviço', name: t(s.Name), command: t(s.ImagePath), state: startTypes[s.StartType] ?? '', where: `HKLM\\SYSTEM\\CurrentControlSet\\Services\\${t(s.Name)}`, detail: `${t(s.Name)} => ${t(s.ImagePath)}` })),
    ...ev.ScheduledTasks.map((k) => {
      const command = `${t(k.ExecPath)} ${t(k.Arguments)}`.trim();
      return { type: 'Tarefa', name: t(k.Name) || t(k.TaskPath), command, state: k.Enabled ? 'Ativada' : 'Desativada', where: t(k.TaskPath), detail: `${t(k.TaskPath)} => ${command}${k.Enabled ? '' : ' (desativada)'}` };
    }),
    ...ev.WmiSubscriptions.map((w) => ({ type: 'WMI', name: t(w.ConsumerName), command: t(w.CommandLine).trim() ? w.CommandLine! : t(w.ScriptText), state: t(w.ConsumerType), where: `${t(w.FilterName)}: ${t(w.FilterQuery)}`, detail: `${t(w.ConsumerName)} (${t(w.ConsumerType)}), filtro ${t(w.FilterName)}` })),
    ...ev.StartupItems.map((s) => ({ type: 'Pasta Inicializar', name: t(s.Path).slice(t(s.Path).lastIndexOf('\\') + 1), command: t(s.Path), state: s.IsLink ? 'Atalho' : 'Arquivo', where: t(s.Scope), detail: `${t(s.Scope)} => ${t(s.Path)}` })),
    ...ev.IfeoEntries.map((i) => ({ type: 'IFEO', name: t(i.ExeName), command: t(i.Debugger), state: i.GlobalFlag ? `GlobalFlag ${i.GlobalFlag}` : '', where: 'Image File Execution Options', detail: `${t(i.ExeName)} => ${t(i.Debugger)}` })),
    ...(appInit ? [{ type: 'AppInit_DLLs', name: 'AppInit_DLLs', command: appInit, state: ev.AppInit.LoadAppInitDlls ? 'Habilitado' : 'Desabilitado', where: 'Windows NT\\CurrentVersion\\Windows', detail: `DLLs: ${appInit}` }] : []),
  ];
}

export const endpoint = (address = '', port = 0) => (!address ? '' : `${address.includes(':') ? `[${address}]` : address}:${port}`);

/** Liga cada evidência ao achado mais grave que fala dela. */
export function findingLinks(findings: Finding[]) {
  const sorted = [...findings].sort(bySeverity);
  const network = sorted.filter((f) => f.attackId === 'T1571' || f.attackId === 'T1071');
  const others = sorted.filter((f) => !network.includes(f));
  const first = <K,>(list: Finding[], key: (f: Finding) => K | undefined) => {
    const map = new Map<K, Finding>();
    for (const f of list) { const k = key(f); if (k !== undefined && !map.has(k)) map.set(k, f); }
    return map;
  };
  const byPid = first(sorted, (f) => f.pid);
  const byFile = first(others.filter((f) => f.pid !== undefined), (f) => f.file?.toLowerCase());
  const byDetail = first(others, (f) => f.detail);
  const wmi = others.filter((f) => f.attackId === 'T1546.003');
  const networkByPid = new Map<number, Finding[]>();
  for (const f of network) if (f.pid !== undefined) networkByPid.set(f.pid, [...(networkByPid.get(f.pid) ?? []), f]);
  return {
    process: (p: Process) => byPid.get(p.Pid) ?? (p.Path ? byFile.get(p.Path.toLowerCase()) : undefined),
    connection: (c: Connection) => {
      const target = `=> ${endpoint(c.RemoteAddress, c.RemotePort)}`;
      return networkByPid.get(c.Pid)?.find((f) => f.detail.endsWith(target) || f.detail.includes(`${target},`) || f.detail.includes(`${target} `));
    },
    persistence: (p: Persistence) => byDetail.get(p.detail) ?? (p.type === 'WMI' ? wmi.find((f) => f.detail.startsWith(`${p.detail}:`)) : undefined),
  };
}

const plain = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
/** Busca sem diferenciar acentos nem maiúsculas; todas as palavras precisam aparecer. */
export function matcher(query: string) {
  const words = plain(query).split(/\s+/).filter(Boolean);
  return (...fields: (string | number | undefined)[]) => {
    if (!words.length) return true;
    const text = plain(fields.join(' '));
    return words.every((w) => text.includes(w));
  };
}

export function caseCustody(a: Analysis, exportedAt?: string): Stage[] {
  const { protection, signature, fingerprint } = a.package;
  const broken = signature === 'INVALID';
  return [
    { name: 'Coletado', note: formatUtc(a.evidence.TimestampUtc ?? ''), state: 'done' },
    protection === 'NONE' ? { name: 'Sem proteção', note: 'Alterações não seriam vistas', state: 'absent' }
      : { name: 'Protegido', note: `${protection === 'ENCRYPTED' ? 'AES-256-GCM' : 'HMAC-SHA256'}, íntegro`, state: 'done' },
    signature === 'VALID' ? { name: 'Assinado', note: `Certificado ${fingerprint?.slice(0, 8)}…`, state: 'done' }
      : broken ? { name: 'Assinatura inválida', note: 'Não confie neste pacote', state: 'broken' }
        : { name: 'Sem assinatura', note: 'Opcional', state: 'absent' },
    { name: 'Analisado', note: formatUtc(a.analyzedAt), state: 'done', afterBreak: broken },
    { name: 'Laudo', note: exportedAt ? formatUtc(exportedAt) : 'Ainda não exportado', state: exportedAt ? 'done' : 'pending', afterBreak: broken },
  ];
}
