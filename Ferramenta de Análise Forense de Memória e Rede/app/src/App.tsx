import { CopySimple, Minus, Moon, Sun, X } from '@phosphor-icons/react';
import { useEffect, useState } from 'react';
import type { Analysis } from './analysis';
import { appWindow, cancelCollection, closeCase, startCollection, systemInfo, type SystemInfo } from './backend';
import { newForm, newRun, withStep, type Form, type Run } from './collection';
import { Logo } from './parts';
import { Case } from './screens/Case';
import { Collect } from './screens/Collect';
import { Home } from './screens/Home';
import { Live } from './screens/Live';
import { OpenPackage } from './screens/OpenPackage';

type Theme = 'light' | 'dark';
const savedTheme = () => localStorage.getItem('tema') as Theme | null;
const systemTheme = (): Theme => (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');

export function App() {
  const [theme, setTheme] = useState<Theme>(() => savedTheme() ?? systemTheme());
  const [system, setSystem] = useState<SystemInfo>();
  const [form, setForm] = useState<Form>(); // Preenchido = tela de coleta
  const [run, setRun] = useState<Run>(); // Preenchido = coleta ao vivo ou terminada

  const [open, setOpen] = useState<{ path: string; analysis: Analysis }>(); // Preenchido = caso aberto
  const [opening, setOpening] = useState<string>(); // Pacote à espera da senha

  useEffect(() => { systemInfo().then(setSystem); }, []);
  useEffect(() => { document.documentElement.dataset.theme = theme; }, [theme]);

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('tema', next);
    setTheme(next);
  }

  async function start(form: Form) {
    setRun(newRun(form, new Date().toISOString()));
    let end: Partial<Run>;
    try {
      const result = await startCollection(form, (event) => setRun((r) => r && withStep(r, event)));
      end = result ? { status: 'done', package: result } : { status: 'cancelled' };
      if (result) setForm(undefined); // As senhas não ficam na memória depois do uso
    } catch (error) {
      end = { status: 'failed', error: String(error) };
    }
    setRun((r) => r && { ...r, ...end, finishedAt: new Date().toISOString() });
  }

  const goHome = () => {
    if (open) closeCase(); // A evidência decifrada sai da memória
    setRun(undefined); setForm(undefined); setOpen(undefined);
  };
  const busy = run?.status === 'running' || run?.status === 'cancelling';
  const ThemeIcon = theme === 'dark' ? Sun : Moon;
  return (
    <div className="app">
      <header className="topbar" data-tauri-drag-region>
        <button className="brand" onClick={goHome} disabled={busy || (!form && !run && !open)}><Logo />DFIR Forensics Toolkit</button>
        {system && <p className="machine" data-tauri-drag-region>{open ? `Caso ${open.analysis.evidence.SystemInfo.Hostname ?? 'sem nome'}` : `${system.host}${system.elevated ? ', como administrador' : ''}`}</p>}
        <div className="window-buttons">
          <button onClick={toggleTheme} aria-label={theme === 'dark' ? 'Usar tema claro' : 'Usar tema escuro'}><ThemeIcon size={18} /></button>
          <button onClick={appWindow.minimize} aria-label="Minimizar"><Minus size={16} /></button>
          <button onClick={appWindow.toggleMaximize} aria-label="Maximizar ou restaurar"><CopySimple size={16} /></button>
          <button className="close" onClick={appWindow.close} aria-label="Fechar"><X size={16} /></button>
        </div>
      </header>
      {system && (open
        ? <Case data={open.analysis} path={open.path} onHome={goHome} />
        : run
        ? <Live run={run} onHome={goHome} onAdjust={() => setRun(undefined)} onAnalyze={setOpening}
            onCancel={() => { setRun({ ...run, status: 'cancelling' }); cancelCollection(); }} />
        : form
          ? <Collect form={form} elevated={system.elevated} onChange={setForm} onStart={() => start(form)} onLeave={goHome} />
          : <Home system={system} onOpen={setOpening} onCollect={() => setForm(newForm(system))} />)}
      {opening && <OpenPackage path={opening} onClose={() => setOpening(undefined)} onOpen={(analysis) => { goHome(); setOpening(undefined); setOpen({ path: opening, analysis }); }} />}
    </div>
  );
}
