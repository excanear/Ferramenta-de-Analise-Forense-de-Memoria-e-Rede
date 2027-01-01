import { MagnifyingGlass } from '@phosphor-icons/react';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  endpoint, lineage, matcher, persistence, processTree, type Analysis, type Connection, type Finding, type findingLinks, type Persistence, type Process, type Row,
} from '../analysis';
import { CopyButton, SeverityMark } from '../parts';
import { Table, type Column, type Sort } from '../Table';

export type Tab = 'processes' | 'connections' | 'persistence';
interface Props { data: Analysis; links: ReturnType<typeof findingLinks>; target: { tab: Tab; pid?: number }; onFinding: (f: Finding) => void }

const signatures: Record<string, string> = { Valid: 'Válida', NotSigned: 'Não assinado', Invalid: 'Inválida' };
const states: Record<string, string> = { Listen: 'Em escuta', Established: 'Conectada', TimeWait: 'Encerrando', CloseWait: 'Encerrando' };
const signature = (p: Process) => signatures[p.SignatureStatus ?? ''] ?? 'Não verificada';

const processColumns: Column<Process>[] = [
  { key: 'name', label: 'Nome', width: 'minmax(190px, 1.3fr)', value: (p) => p.Name ?? '' },
  { key: 'pid', label: 'PID', width: '76px', mono: true, value: (p) => p.Pid },
  { key: 'signature', label: 'Assinatura', width: '126px', value: signature },
  { key: 'path', label: 'Caminho', width: 'minmax(160px, 2fr)', mono: true, value: (p) => p.Path ?? '' },
];
const persistenceColumns: Column<Persistence>[] = [
  { key: 'type', label: 'Tipo', width: '136px', value: (p) => p.type },
  { key: 'name', label: 'Nome', width: 'minmax(140px, 1fr)', value: (p) => p.name },
  { key: 'state', label: 'Estado', width: '130px', value: (p) => p.state },
  { key: 'command', label: 'Comando', width: 'minmax(160px, 2fr)', mono: true, value: (p) => p.command },
];
function connectionColumns(geo: Analysis['geo']): Column<Connection>[] {
  const columns: Column<Connection>[] = [
    { key: 'process', label: 'Processo', width: 'minmax(130px, 1fr)', value: (c) => c.ProcessName ?? '' },
    { key: 'pid', label: 'PID', width: '76px', mono: true, value: (c) => c.Pid },
    { key: 'protocol', label: 'Protocolo', width: '98px', value: (c) => c.Protocol ?? '' },
    { key: 'local', label: 'Local', width: 'minmax(130px, 1fr)', mono: true, value: (c) => endpoint(c.LocalAddress, c.LocalPort) },
    { key: 'remote', label: 'Remoto', width: 'minmax(130px, 1fr)', mono: true, value: (c) => (c.RemotePort ? endpoint(c.RemoteAddress, c.RemotePort) : '') },
    { key: 'state', label: 'Estado', width: '112px', value: (c) => states[c.State ?? ''] ?? c.State ?? '' },
  ];
  if (Object.keys(geo).length) columns.push({ key: 'owner', label: 'Dono do IP', width: 'minmax(120px, 1fr)', value: (c) => { const g = geo[c.RemoteAddress ?? '']; return g ? [g.country, g.org].filter(Boolean).join(', ') : ''; } });
  return columns;
}

export function Explorer({ data, links, target, onFinding }: Props) {
  const { evidence: ev, geo } = data;
  const [tab, setTab] = useState<Tab>(target.tab);
  const byPid = useMemo(() => new Map(ev.Processes.map((p) => [p.Pid, p])), [ev]);
  const entries = useMemo(() => persistence(ev), [ev]);
  const connections = useMemo(() => connectionColumns(geo), [geo]);
  const [pid, setPid] = useState(target.pid);
  const openProcess = (next: number) => { setPid(next); setTab('processes'); };
  const tabs: [Tab, string, number][] = [['processes', 'Processos', ev.Processes.length], ['connections', 'Conexões', ev.Connections.length], ['persistence', 'Persistência', entries.length]];

  return (
    <div className="explorer">
      <h1 className="sr-only">Explorador</h1>
      <div className="tabs" role="group" aria-label="Tipo de evidência">
        {tabs.map(([id, label, count]) => <button key={id} aria-pressed={tab === id} onClick={() => setTab(id)}>{label}<span>{count.toLocaleString('pt-BR')}</span></button>)}
      </div>
      {tab === 'processes' && (
        <Pane key={`p${pid}`} label="Processos" items={ev.Processes} columns={processColumns} finding={links.process} search={(p) => [p.Name, p.Pid, p.Path, p.CommandLine, p.Sha256, p.Publisher]}
          placeholder="Buscar nome, PID, caminho ou hash" tree initial={pid === undefined ? undefined : (p) => p.Pid === pid}
          detail={(p, f) => (
            <Detail title={p.Name || 'Sem nome'} finding={f} onFinding={onFinding} facts={[
              ['PID', p.Pid], ['Caminho', p.Path, true], ['Linha de comando', p.CommandLine, true], ['SHA-256', p.Sha256, true],
              ['Assinatura', [signature(p), p.Publisher].filter(Boolean).join(', ')], ['Janela visível', p.HasWindow ? 'Sim' : 'Não'],
              ['Iniciado por', lineage(byPid, p.Pid).slice(0, -1).map((x) => `${x.Name} (${x.Pid})`).join(' > ')],
            ]} />
          )} />
      )}
      {tab === 'connections' && (
        <Pane label="Conexões" items={ev.Connections} columns={connections} finding={links.connection} placeholder="Buscar processo, IP, porta ou estado"
          search={(c) => [...connections.map((k) => k.value(c)), c.State]}
          detail={(c, f) => {
            const g = geo[c.RemoteAddress ?? ''];
            return (
              <Detail title={c.ProcessName || 'Processo desconhecido'} finding={f} onFinding={onFinding} facts={[
                ['PID', c.Pid], ['Protocolo', c.Protocol], ['Endereço local', endpoint(c.LocalAddress, c.LocalPort), true], ['Endereço remoto', c.RemotePort ? endpoint(c.RemoteAddress, c.RemotePort) : undefined, true],
                ['Estado', states[c.State ?? ''] ?? c.State], ['Nome do host', g?.host], ['País', g?.country], ['Dono do IP', g && [g.asn, g.org].filter(Boolean).join(', ')],
              ]}>
                {byPid.has(c.Pid) && <button className="button quiet" onClick={() => openProcess(c.Pid)}>Ver o processo</button>}
              </Detail>
            );
          }} />
      )}
      {tab === 'persistence' && (
        <Pane label="Persistência" items={entries} columns={persistenceColumns} finding={links.persistence} search={(p) => [p.type, p.name, p.command, p.state, p.where]} placeholder="Buscar nome, comando ou tipo"
          detail={(p, f) => <Detail title={p.name || 'Sem nome'} finding={f} onFinding={onFinding} facts={[['Tipo', p.type], ['Estado', p.state], ['Comando', p.command, true], ['Local', p.where, true]]} />} />
      )}
    </div>
  );
}

interface PaneProps<T> {
  label: string; items: T[]; columns: Column<T>[]; finding: (item: T) => Finding | undefined; search: (item: T) => (string | number | undefined)[];
  placeholder: string; tree?: boolean; initial?: (item: T) => boolean; detail: (item: T, finding?: Finding) => ReactNode;
}

function Pane<T>({ label, items, columns, finding, search, placeholder, tree = false, initial, detail }: PaneProps<T>) {
  const [query, setQuery] = useState('');
  const [onlyFindings, setOnlyFindings] = useState(false);
  const [sort, setSort] = useState<Sort>();
  const [closed, setClosed] = useState<ReadonlySet<number>>(new Set());
  const asTree = tree && !sort && !query.trim() && !onlyFindings; // Filtrar ou ordenar desfaz a hierarquia

  const all = useMemo<Row<T>[]>(() => items.map((item, i) => ({ id: `p${i}`, item, level: 0, children: 0, finding: finding(item) })), [items, finding]);
  const rows = useMemo(() => {
    if (asTree) return processTree(items as unknown as Process[], closed, finding as unknown as (p: Process) => Finding | undefined) as unknown as Row<T>[];
    const match = matcher(query);
    const found = all.filter((r) => (!onlyFindings || r.finding) && match(...search(r.item)));
    const column = sort && columns.find((c) => c.key === sort.key);
    if (!column) return found;
    const order = new Intl.Collator('pt-BR', { numeric: true }).compare;
    return found.map((row) => ({ row, value: column.value(row.item) }))
      .sort((a, b) => (typeof a.value === 'number' && typeof b.value === 'number' ? a.value - b.value : order(String(a.value), String(b.value))) * (sort.down ? -1 : 1))
      .map((x) => x.row);
  }, [all, asTree, closed, columns, finding, items, onlyFindings, query, search, sort]);

  const [selected, setSelected] = useState(() => (initial ? all.find((r) => initial(r.item))?.id : undefined));
  const current = rows.find((r) => r.id === selected) ?? rows[0];
  useEffect(() => { if (current && current.id !== selected) setSelected(current.id); }, [current, selected]);
  const withFindings = useMemo(() => all.filter((r) => r.finding).length, [all]);
  const toggle = (item: T) => {
    const id = (item as unknown as Process).Pid;
    setClosed((c) => { const next = new Set(c); if (!next.delete(id)) next.add(id); return next; });
  };

  return (
    <>
      <div className="explorer-tools">
        <label className="search"><MagnifyingGlass size={18} /><input type="search" aria-label={`Buscar em ${label.toLowerCase()}`} placeholder={placeholder} value={query} onChange={(e) => setQuery(e.target.value)} /></label>
        <div className="filters"><button aria-pressed={onlyFindings} onClick={() => setOnlyFindings(!onlyFindings)}>Só com achado <span>{withFindings}</span></button></div>
        <p className="hint" role="status">{rows.length === items.length ? `${items.length.toLocaleString('pt-BR')} no total` : `${rows.length.toLocaleString('pt-BR')} de ${items.length.toLocaleString('pt-BR')}`}</p>
      </div>
      <div className="explorer-body">
        {rows.length ? (
          <Table label={label} columns={columns} rows={rows} sort={sort} onSort={setSort} selected={current?.id} onSelect={(r) => setSelected(r.id)} tree={asTree}
            isClosed={(item) => closed.has((item as unknown as Process).Pid)} onToggle={toggle} mark={(r) => r.finding && <SeverityMark value={r.finding.severity} />} />
        ) : (
          <div className="coming">
            <h2>{items.length ? 'Nada com esses filtros' : 'Nada coletado aqui'}</h2>
            <p>{items.length ? 'Tente outro termo ou limpe a busca.' : 'O item pode ter sido desmarcado na coleta. O Painel mostra o que faltou.'}</p>
            {items.length > 0 && <button className="button" onClick={() => { setQuery(''); setOnlyFindings(false); }}>Limpar filtros</button>}
          </div>
        )}
        {current && detail(current.item, current.finding)}
      </div>
    </>
  );
}

type Fact = [label: string, value: string | number | undefined, mono?: boolean];
function Detail({ title, facts, finding, onFinding, children }: { title: string; facts: Fact[]; finding?: Finding; onFinding: (f: Finding) => void; children?: ReactNode }) {
  return (
    <aside className="explorer-detail" aria-label="Detalhe da evidência" tabIndex={0}>
      <h2>{title}</h2>
      {finding && <button className="linked" onClick={() => onFinding(finding)}><SeverityMark value={finding.severity} />{finding.summary}</button>}
      <dl>
        {facts.filter(([, value]) => value !== undefined && value !== '').map(([label, value, mono]) => (
          <div key={label}><dt>{label}</dt><dd>{mono ? <><code>{value}</code><CopyButton text={String(value)} label="Copiar" /></> : value}</dd></div>
        ))}
      </dl>
      {children}
    </aside>
  );
}
