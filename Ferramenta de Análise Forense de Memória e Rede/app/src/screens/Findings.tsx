import { MagnifyingGlass, TreeStructure } from '@phosphor-icons/react';
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { bySeverity, lineage, matcher, severityLabel, severityOrder, tacticLabel, type Analysis, type Finding, type Severity } from '../analysis';
import { CopyButton, SeverityMark } from '../parts';
import { techniqueOf } from '../techniques';

interface Props { data: Analysis; selected?: number; onSelect: (f: Finding) => void; onProcess: (pid: number) => void }

export function Findings({ data, selected, onSelect: select, onProcess }: Props) {
  const [query, setQuery] = useState('');
  const [severities, setSeverities] = useState<Severity[]>([]);
  const list = useRef<HTMLUListElement>(null);

  const visible = useMemo(() => {
    const match = matcher(query);
    return [...data.findings].sort(bySeverity).filter((f) =>
      (severities.length === 0 || severities.includes(f.severity)) &&
      match(f.summary, f.detail, f.attackId, tacticLabel(f.attackTactic)));
  }, [data, query, severities]);
  const current = visible.find((f) => f.id === selected) ?? visible[0];

  const toggle = (s: Severity) => setSeverities((v) => (v.includes(s) ? v.filter((x) => x !== s) : [...v, s]));
  const clear = () => { setQuery(''); setSeverities([]); };

  useEffect(() => { list.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest' }); }, [current?.id]);

  function onKeyDown(event: KeyboardEvent) {
    const step = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : 0;
    const next = step && current && visible[visible.indexOf(current) + step];
    if (!next) return;
    event.preventDefault();
    select(next);
    list.current?.querySelector<HTMLElement>(`[data-id="${next.id}"]`)?.focus();
  }

  return (
    <div className="findings">
      <section className="finding-list">
        <h1>Achados</h1>
        <label className="search">
          <MagnifyingGlass size={18} />
          <input id="finding-search" type="search" placeholder="Buscar arquivo, IP, PID ou técnica" aria-label="Buscar nos achados" value={query} onChange={(e) => setQuery(e.target.value)} />
        </label>
        <div className="filters" role="group" aria-label="Filtrar por severidade">
          {severityOrder.map((s) => (
            <button key={s} aria-pressed={severities.includes(s)} onClick={() => toggle(s)}>
              <SeverityMark value={s} label /> {data.findings.filter((f) => f.severity === s).length}
            </button>
          ))}
        </div>
        <p className="hint" role="status">{visible.length === data.findings.length ? `${visible.length} achados` : `${visible.length} de ${data.findings.length} achados`}</p>
        <ul ref={list} onKeyDown={onKeyDown}>
          {visible.map((f) => (
            <li key={f.id}>
              <button data-id={f.id} aria-current={f === current || undefined} onClick={() => select(f)}>
                <SeverityMark value={f.severity} />
                <span><strong>{f.summary}</strong><code>{f.detail}</code></span>
              </button>
            </li>
          ))}
        </ul>
      </section>

      {current ? <Detail key={current.id} data={data} finding={current} onSelect={select} onProcess={onProcess} /> : (
        <section className="coming">
          <h2>{data.findings.length ? 'Nenhum achado com esses filtros' : 'Nenhum achado neste pacote'}</h2>
          <p>{data.findings.length ? 'Tente outro termo ou volte a mostrar todos.' : 'As evidências coletadas continuam no Explorador.'}</p>
          {data.findings.length > 0 && <button className="button" onClick={clear}>Limpar filtros</button>}
        </section>
      )}
    </div>
  );
}

function Detail({ data, finding, onSelect, onProcess }: { data: Analysis; finding: Finding } & Pick<Props, 'onSelect' | 'onProcess'>) {
  const technique = techniqueOf(finding.attackId);
  const related = finding.file ? data.findings.filter((f) => f.file?.toLowerCase() === finding.file!.toLowerCase() && f !== finding).slice(0, 20) : [];
  const origin = useMemo(() => (finding.pid === undefined ? [] : lineage(new Map(data.evidence.Processes.map((p) => [p.Pid, p])), finding.pid)), [data, finding]);
  return (
    <article className="detail" aria-label="Detalhe do achado">
      <p className="risk" data-severity={finding.severity}><SeverityMark value={finding.severity} />Severidade {severityLabel[finding.severity].toLowerCase()}</p>
      <h2>{finding.summary}</h2>

      <div className="evidence">
        <code>{finding.detail}</code>
        <CopyButton text={finding.detail} label="Copiar evidência" />
      </div>

      {origin.length > 0 && (
        <section>
          <h3>{origin.length > 1 ? 'Quem iniciou o processo' : 'Processo'}</h3>
          <ol className="lineage">
            {origin.map((p, i) => <li key={p.Pid} style={{ '--depth': i } as React.CSSProperties}><span>{p.Name}</span><code>{p.Pid}</code></li>)}
          </ol>
          <button className="button quiet" onClick={() => onProcess(finding.pid!)}><TreeStructure size={16} />Ver no Explorador</button>
        </section>
      )}

      <section><h3>Por que importa</h3><p>{technique.why}</p></section>
      <section><h3>O que verificar</h3><ul className="checks">{technique.check.map((c) => <li key={c}>{c}</li>)}</ul></section>

      {related.length > 0 && (
        <section>
          <h3>O mesmo arquivo em outros achados</h3>
          <ul className="related">
            {related.map((f) => <li key={f.id}><button onClick={() => onSelect(f)}><SeverityMark value={f.severity} />{f.summary}</button></li>)}
          </ul>
        </section>
      )}

      {finding.attackId && (
        <section className="technique">
          <h3>MITRE ATT&amp;CK</h3>
          <p><code>{finding.attackId}</code> {technique.name}, tática {tacticLabel(finding.attackTactic).toLowerCase()}</p>
          <CopyButton text={finding.attackId} label="Copiar código" />
        </section>
      )}
    </article>
  );
}
