import { FolderOpen, Scan, ShieldWarning, X } from '@phosphor-icons/react';
import { useEffect, useState } from 'react';
import { riskOf } from '../analysis';
import { choosePackage, forgetCase, recentCases, relaunchElevated, revealCase, type RecentCase, type SystemInfo } from '../backend';
import { formatSize, formatUtc } from '../collection';
import { SeverityMark } from '../parts';

const protectionText: Record<string, string> = { Encrypted: 'Criptografado', Hmac: 'Aberto, com HMAC', None: 'Sem proteção' };

export function Home({ system, onCollect, onOpen }: { system: SystemInfo; onOpen: (path: string) => void; onCollect: () => void }) {
  const [cases, setCases] = useState<RecentCase[]>();
  const [problem, setProblem] = useState('');
  const [elevation, setElevation] = useState('');

  const load = () => recentCases().then(setCases);
  useEffect(() => { load(); }, []);
  const attempt = (action: Promise<void>) => action.then(() => setProblem(''), (e) => setProblem(String(e))).then(load);

  return (
    <main className="home">
      <section className="start">
        <h1>O que aconteceu neste computador?</h1>
        <p>Colete as evidências aqui ou abra um pacote trazido de outra máquina.</p>
        <div className="actions">
          <button className="button primary" onClick={onCollect}><Scan size={20} />Nova coleta</button>
          <button className="button" onClick={async () => { const path = await choosePackage(); if (path) onOpen(path); }}><FolderOpen size={20} />Abrir pacote</button>
        </div>
        {!system.elevated && (
          <div className="notice">
            <ShieldWarning size={22} />
            <div>
              <strong>Você não está como administrador</strong>
              <p>A coleta funciona, mas parte dos processos, das tarefas e das assinaturas WMI pode faltar.</p>
              <button className="link" onClick={() => { setElevation(''); relaunchElevated().catch((e) => setElevation(String(e))); }}>Reabrir como administrador</button>
              {elevation && <p className="error" role="alert">{elevation}</p>}
            </div>
          </div>
        )}
      </section>

      <section className="recent">
        <h2>Casos recentes</h2>
        {cases?.length === 0 && <p className="empty">Os pacotes que você coletar ou abrir aparecem aqui.</p>}
        {!!cases?.length && (
          <ul>
            {cases.map((c) => (
              <li key={c.path}>
                <button className="recent-name" disabled={c.missing} onClick={() => onOpen(c.path)}><strong>{c.name}</strong><code>{c.path}</code></button>
                <div className="recent-facts">
                  {c.missing
                    ? <span className="error">O arquivo não está mais neste caminho</span>
                    : <span>{c.risk ? <span className="risk-line"><SeverityMark value={riskOf(c.risk).severity} />{riskOf(c.risk).label}</span> : <>{protectionText[c.protection] ?? c.protection}{c.signed && ', assinado'}</>}</span>}
                  <span>{formatUtc(c.collectedAt)}, {formatSize(c.size)}</span>
                </div>
                <button className="icon-button" disabled={c.missing} onClick={() => attempt(revealCase(c.path))} aria-label={`Mostrar ${c.name} na pasta`} title="Mostrar na pasta"><FolderOpen size={20} /></button>
                <button className="icon-button" onClick={() => attempt(forgetCase(c.path))} aria-label={`Tirar ${c.name} da lista`} title="Tirar da lista. O pacote continua no disco."><X size={18} /></button>
              </li>
            ))}
          </ul>
        )}
        {problem && <p className="error" role="alert">{problem}</p>}
        <p className="hint">Só o nome, o caminho, a data e o nível de risco ficam guardados. A senha nunca é salva.</p>
      </section>
    </main>
  );
}
