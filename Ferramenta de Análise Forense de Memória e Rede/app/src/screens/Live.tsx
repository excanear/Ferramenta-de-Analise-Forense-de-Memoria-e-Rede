import { Check, CircleNotch, FileMagnifyingGlass, FolderOpen, House, Minus, SlidersHorizontal, Warning, X } from '@phosphor-icons/react';
import { useEffect, useRef, useState } from 'react';
import { revealCase } from '../backend';
import { custody, formatSize, formatTime, items, type Run, type StepState } from '../collection';
import { CopyButton, CustodyLine } from '../parts';

const stateText: Record<StepState['state'], string> = { waiting: 'Aguardando', running: 'Coletando', done: 'Coletado', failed: 'Falhou', skipped: 'Não coletado' };

export function Live({ run, onCancel, onHome, onAdjust, onAnalyze }: { run: Run; onCancel: () => void; onHome: () => void; onAdjust: () => void; onAnalyze: (path: string) => void }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [problem, setProblem] = useState('');
  const active = run.status === 'running' || run.status === 'cancelling';
  useEffect(() => { heading.current?.focus(); }, [active]);

  const states = Object.values(run.steps);
  const failed = states.filter((s) => s.state === 'failed').length;
  const writing = active && states.every((s) => s.state !== 'waiting' && s.state !== 'running');
  // Recusada antes de começar: uma lista de itens interrompidos daria a entender que algo foi lido
  const started = active || states.some((s) => s.state !== 'waiting' && s.state !== 'skipped');
  const title = {
    running: writing ? 'Protegendo e gravando o pacote' : 'Coletando evidências',
    cancelling: 'Cancelando',
    done: failed ? `Pacote gravado, com ${failed === 1 ? 'uma falha' : `${failed} falhas`}` : 'Pacote gravado',
    cancelled: 'Coleta cancelada',
    failed: started ? 'A coleta não terminou' : 'A coleta não começou',
  }[run.status];
  const p = run.package;

  return (
    <>
      <CustodyLine stages={custody(run)} />
      <main className="live">
        <section className="progress">
          <h1 ref={heading} tabIndex={-1} aria-live="polite">{title}</h1>
          {run.status === 'cancelled' && <p>Nenhum pacote foi gravado. Suas escolhas continuam no formulário.</p>}
          {run.status === 'failed' && <p className="warning" role="alert"><Warning size={20} />{run.error} Nenhum pacote foi gravado.</p>}
          {started && <ul>
            {items.map(({ id, name }) => {
              const s = run.steps[id];
              // Um item interrompido no meio não pode parecer que ainda roda
              const state = !active && s.state === 'running' ? 'waiting' : s.state;
              return (
                <li key={id} data-state={state}>
                  <StateIcon state={state} />
                  <strong>{name}</strong>
                  <span>{s.text ?? (!active && state === 'waiting' ? 'Interrompido' : stateText[state])}</span>
                  <span className="time">{s.ms && state !== 'running' ? formatTime(s.ms) : ''}</span>
                </li>
              );
            })}
          </ul>}
          <div className="actions">
            {active && <button className="button" onClick={onCancel} disabled={run.status === 'cancelling'}><X size={18} />Cancelar coleta</button>}
            {p && <button className="button primary" onClick={() => onAnalyze(p.path)}><FileMagnifyingGlass size={20} />Analisar agora</button>}
            {p && <button className="button" onClick={() => revealCase(p.path).catch((e) => setProblem(String(e)))}><FolderOpen size={20} />Mostrar na pasta</button>}
            {(run.status === 'cancelled' || run.status === 'failed') && <button className="button primary" onClick={onAdjust}><SlidersHorizontal size={20} />Ajustar e tentar de novo</button>}
            {!active && <button className="button" onClick={onHome}><House size={20} />Voltar ao início</button>}
          </div>
          {problem && <p className="error" role="alert">{problem}</p>}
        </section>

        {p && (
          <aside className="result">
            <h2>O pacote</h2>
            <dl>
              <dt>Arquivo</dt><dd><code>{p.path}</code><CopyButton text={p.path} label="Copiar caminho" /></dd>
              <dt>Tamanho</dt><dd>{formatSize(p.size)}</dd>
              {p.signer && <><dt>Assinado por</dt><dd>{p.signer}</dd></>}
              {p.fingerprint && <><dt>SHA-256 do certificado</dt><dd><code>{p.fingerprint}</code><CopyButton text={p.fingerprint} label="Copiar impressão digital" /></dd></>}
            </dl>
            <h2>O que faltou</h2>
            {p.limitations.length
              ? <><p className="hint">Estas limitações vão dentro do pacote e saem no laudo.</p><ul>{p.limitations.map((l) => <li key={l}>{l}</li>)}</ul></>
              : <p>Nada: todos os itens foram coletados por completo.</p>}
          </aside>
        )}
      </main>
    </>
  );
}

function StateIcon({ state }: { state: StepState['state'] }) {
  if (state === 'done') return <Check size={18} weight="bold" />;
  if (state === 'failed') return <Warning size={18} weight="bold" />;
  if (state === 'running') return <CircleNotch className="spin" size={18} weight="bold" />;
  return <Minus size={18} />;
}
