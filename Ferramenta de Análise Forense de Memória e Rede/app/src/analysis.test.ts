import { expect, test } from 'vitest';
import { caseCustody, findingLinks, lineage, matcher, persistence, processTree, repeatedFiles, riskOf, type Analysis, type Evidence, type Finding, type Process } from './analysis';

const finding = (id: number, rest: Partial<Finding>): Finding => ({ id, severity: 'Low', summary: '', detail: '', attackId: '', attackTactic: '', ...rest });
const process = (Pid: number, ParentPid: number, rest: Partial<Process> = {}): Process => ({ Pid, ParentPid, HasWindow: false, IsHiddenCandidate: false, ...rest });
const none = () => undefined;

test('a árvore mostra todo processo uma única vez, mesmo com pai ausente ou ciclo', () => {
  const list = [process(1, 0), process(2, 1), process(3, 2), process(9, 77), process(20, 21), process(21, 20), process(5, 5)];
  const rows = processTree(list, new Set(), none);
  expect(rows.map((r) => r.item.Pid).sort((a, b) => a - b)).toEqual([1, 2, 3, 5, 9, 20, 21]);
  expect(rows.filter((r) => r.item.Pid < 4).map((r) => r.level)).toEqual([0, 1, 2]);
  expect(processTree(list, new Set([1]), none).map((r) => r.item.Pid)).not.toContain(3);
});

test('a linhagem para em um ciclo', () => {
  const map = new Map([process(1, 0), process(2, 1), process(20, 21), process(21, 20)].map((p) => [p.Pid, p]));
  expect(lineage(map, 2).map((p) => p.Pid)).toEqual([1, 2]);
  expect(lineage(map, 20)).toHaveLength(2);
  expect(lineage(map, 99)).toEqual([]);
});

test('arquivo repetido ignora maiúsculas e os programas do Windows', () => {
  const ps = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const found = repeatedFiles([finding(1, { file: 'C:\\a.exe' }), finding(2, { file: 'c:\\A.exe' }), finding(3, { file: ps }), finding(4, { file: ps }), finding(5, { file: 'C:\\b.exe' })]);
  expect(found.map(([file, list]) => [file, list.length])).toEqual([['C:\\a.exe', 2]]);
});

test('cada evidência encontra o próprio achado', () => {
  const ev = {
    Registry: { RunKeys: [{ Hive: 'HKCU', KeyPath: 'Run', Name: 'X', Value: 'C:\\x.exe' }], Services: [{ Name: 'S', ImagePath: 'C:\\s.exe', StartType: 2 }] },
    ScheduledTasks: [{ TaskPath: '\\T', Name: 'T', Enabled: false, ExecPath: 'C:\\t.exe' }],
    WmiSubscriptions: [{ ConsumerName: 'C', ConsumerType: 'CommandLineEventConsumer', FilterName: 'F', CommandLine: 'cmd' }],
    StartupItems: [{ Scope: 'Usuário', Path: 'C:\\i.lnk', IsLink: true }], IfeoEntries: [{ ExeName: 'sethc.exe', Debugger: 'cmd.exe' }],
    AppInit: { AppInitDlls: 'C:\\a.dll', LoadAppInitDlls: true },
  } as unknown as Evidence;
  // Mesmos textos que Heuristics.java monta
  const details = ['HKCU\\Run: X = C:\\x.exe', 'S => C:\\s.exe', '\\T => C:\\t.exe (desativada)', 'C (CommandLineEventConsumer), filtro F: cmd', 'Usuário => C:\\i.lnk', 'sethc.exe => cmd.exe', 'DLLs: C:\\a.dll'];
  const links = findingLinks(details.map((detail, i) => finding(i + 1, { detail, attackId: i === 3 ? 'T1546.003' : 'x' })));
  expect(persistence(ev).map((p) => links.persistence(p)?.id)).toEqual([1, 2, 3, 4, 5, 6, 7]);

  const net = findingLinks([finding(1, { pid: 4, attackId: 'T1571', detail: 'PID 4 (a) => 1.1.1.1:80' }), finding(2, { pid: 4, severity: 'High', attackId: 'T1571', detail: 'PID 4 (a) => 1.1.1.1:8080, assinatura: inválida' })]);
  const connection = { Pid: 4, LocalPort: 1, RemoteAddress: '1.1.1.1' };
  expect(net.connection({ ...connection, RemotePort: 80 })?.id).toBe(1);
  expect(net.connection({ ...connection, RemotePort: 8080 })?.id).toBe(2);
  expect(net.connection({ ...connection, RemotePort: 808 })).toBeUndefined();
  expect(net.process(process(4, 0))?.id).toBe(2);
});

test('busca sem acento, com todas as palavras', () => {
  const match = matcher('persistencia UPD');
  expect(match('Persistência', 'updsvc.exe')).toBe(true);
  expect(match('Persistência')).toBe(false);
});

test('a linha de custódia rompe na assinatura inválida', () => {
  const a = { analyzedAt: '2026-01-01T00:00:00Z', package: { version: 2, protection: 'NONE', signature: 'INVALID' }, evidence: {} } as unknown as Analysis;
  expect(caseCustody(a).map((s) => s.state)).toEqual(['done', 'absent', 'broken', 'done', 'pending']);
  expect(caseCustody(a).map((s) => !!s.afterBreak)).toEqual([false, false, false, true, true]);
  expect(riskOf('CRÍTICO')).toEqual({ label: 'Risco crítico', severity: 'High' });
});
