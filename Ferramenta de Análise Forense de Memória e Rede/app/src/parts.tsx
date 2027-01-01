import { Check, Copy, Minus } from '@phosphor-icons/react';
import { useState, type CSSProperties } from 'react';
import type { Stage } from './collection';

/** Régua em L, usada como escala nas fotos de perícia. */
export function Logo() {
  return (
    <svg className="logo" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M2 2h7v13h13v7H2z" />
      <path className="ticks" d="M5 6h4M5 11h4M13 15v4M18 15v4" />
    </svg>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  async function copy() {
    try { await navigator.clipboard.writeText(text); setState('done'); } catch { setState('failed'); }
    setTimeout(() => setState('idle'), 1800);
  }
  return (
    <button type="button" className="button quiet" onClick={copy}>
      {state === 'done' ? <Check size={16} /> : <Copy size={16} />}
      <span aria-live="polite">{state === 'done' ? 'Copiado' : state === 'failed' ? 'Selecione e copie o texto' : label}</span>
    </button>
  );
}

/** Do computador investigado ao laudo. */
export function CustodyLine({ stages }: { stages: Stage[] }) {
  return (
    <ol className="custody" aria-label="Linha de custódia">
      {stages.map((s, i) => (
        <li key={i} data-state={s.state} style={{ '--i': i } as CSSProperties}>
          <span className="node">
            {s.state === 'done' && <Check size={13} weight="bold" />}
            {s.state === 'absent' && <Minus size={13} weight="bold" />}
          </span>
          <span className="stage"><strong>{s.name}</strong><span>{s.note}</span></span>
        </li>
      ))}
    </ol>
  );
}
