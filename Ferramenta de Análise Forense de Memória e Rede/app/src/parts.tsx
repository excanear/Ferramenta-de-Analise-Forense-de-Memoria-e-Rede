import { Check, Copy, LinkBreak, Minus } from '@phosphor-icons/react';
import { useState, type CSSProperties, type ReactNode } from 'react';
import { severityLabel, type Severity } from './analysis';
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

const bars: Record<Severity, number> = { High: 3, Medium: 2, Low: 1 };

/** A quantidade de barras repete a cor, para quem não distingue uma da outra. */
export function SeverityMark({ value, label = false }: { value: Severity; label?: boolean }) {
  return (
    <span className="severity" data-severity={value}>
      <svg viewBox="0 0 14 14" width="14" height="14" role={label ? undefined : 'img'} aria-hidden={label || undefined}
        aria-label={label ? undefined : `Severidade ${severityLabel[value].toLowerCase()}`}>
        {[0, 1, 2].map((i) => <rect key={i} x={i * 5} y={8 - i * 4} width="4" height={6 + i * 4} rx="1" opacity={i < bars[value] ? 1 : 0.22} />)}
      </svg>
      {label && severityLabel[value]}
    </span>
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
        <li key={i} data-state={s.state} data-after-break={s.afterBreak || undefined} style={{ '--i': i } as CSSProperties}>
          <span className="node">
            {s.state === 'done' && <Check size={13} weight="bold" />}
            {s.state === 'absent' && <Minus size={13} weight="bold" />}
            {s.state === 'broken' && <LinkBreak size={15} weight="bold" />}
          </span>
          <span className="stage"><strong>{s.name}</strong><span>{s.note}</span></span>
        </li>
      ))}
    </ol>
  );
}

type Aria = { id: string; 'aria-invalid': boolean; 'aria-describedby': string };
export function Field({ id, label, help, error, children }: { id: string; label: string; help?: string; error?: string; children: (aria: Aria) => ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, 'aria-invalid': !!error, 'aria-describedby': `${id}-help` })}
      <p id={`${id}-help`} className={error ? 'error' : 'hint'} role={error ? 'alert' : undefined}>{error ?? help}</p>
    </div>
  );
}
