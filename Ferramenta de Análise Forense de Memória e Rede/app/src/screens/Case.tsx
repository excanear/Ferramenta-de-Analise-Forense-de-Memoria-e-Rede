import { FileMagnifyingGlass, House, ListMagnifyingGlass, SquaresFour } from '@phosphor-icons/react';
import { useMemo, useState } from 'react';
import { caseCustody, findingLinks, type Analysis, type Finding } from '../analysis';
import { CustodyLine } from '../parts';
import { Explorer, type Tab } from './Explorer';
import { Findings } from './Findings';
import { Overview } from './Overview';

const views = [
  { id: 'overview', label: 'Painel', icon: SquaresFour },
  { id: 'findings', label: 'Achados', icon: ListMagnifyingGlass },
  { id: 'explorer', label: 'Explorador', icon: FileMagnifyingGlass },
] as const;

export function Case({ data, onHome }: { data: Analysis; onHome: () => void }) {
  const [view, setView] = useState<(typeof views)[number]['id']>('overview');
  const [finding, setFinding] = useState<number>();
  const [target, setTarget] = useState<{ tab: Tab; pid?: number }>({ tab: 'processes' });
  const links = useMemo(() => findingLinks(data.findings), [data]);
  const stages = useMemo(() => caseCustody(data), [data]);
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
        </main>
      </div>
    </>
  );
}
