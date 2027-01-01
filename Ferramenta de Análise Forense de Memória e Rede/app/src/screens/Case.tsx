import { FileMagnifyingGlass, FileText, House, ListMagnifyingGlass, SquaresFour } from '@phosphor-icons/react';
import { useMemo, useState } from 'react';
import { caseCustody, findingLinks, type Analysis, type Finding } from '../analysis';
import { CustodyLine } from '../parts';
import { Explorer, type Tab } from './Explorer';
import { Findings } from './Findings';
import { Overview } from './Overview';
import { newReport, type ReportFile } from '../report';
import { Report } from './Report';

const views = [
  { id: 'overview', label: 'Painel', icon: SquaresFour },
  { id: 'findings', label: 'Achados', icon: ListMagnifyingGlass },
  { id: 'explorer', label: 'Explorador', icon: FileMagnifyingGlass },
  { id: 'report', label: 'Laudo', icon: FileText },
] as const;

export function Case({ data, path, onHome }: { data: Analysis; path: string; onHome: () => void }) {
  const [view, setView] = useState<(typeof views)[number]['id']>('overview');
  const [finding, setFinding] = useState<number>();
  const [target, setTarget] = useState<{ tab: Tab; pid?: number }>({ tab: 'processes' });
  const [form, setForm] = useState(() => newReport(path));
  const [exported, setExported] = useState<{ at: string; files: ReportFile[] }>();
  const links = useMemo(() => findingLinks(data.findings), [data]);
  const stages = useMemo(() => caseCustody(data, exported?.at), [data, exported]);
  const openFinding = (f: Finding) => { setFinding(f.id); setView('findings'); };
  const openProcess = (pid: number) => { setTarget({ tab: 'processes', pid }); setView('explorer'); };

  return (
    <>
      <CustodyLine stages={stages} />
      <div className="workspace">
        <nav className="rail" aria-label="Seções do caso">
          <button onClick={onHome}><House size={22} />Início</button>
          {views.map(({ id, label, icon: Icon }) => (
            <button key={id} onClick={() => setView(id)} aria-current={view === id ? 'page' : undefined}><Icon size={22} weight={view === id ? 'fill' : 'regular'} />{label}</button>
          ))}
        </nav>
        <main>
          {view === 'overview' && <Overview data={data} onFinding={openFinding} />}
          {view === 'findings' && <Findings data={data} selected={finding} onSelect={(f) => setFinding(f.id)} onProcess={openProcess} />}
          {view === 'explorer' && <Explorer data={data} links={links} target={target} onFinding={openFinding} />}
          {view === 'report' && <Report data={data} form={form} files={exported?.files} onChange={setForm}
            onExport={(files) => setExported({ at: new Date().toISOString(), files })} />}
        </main>
      </div>
    </>
  );
}
