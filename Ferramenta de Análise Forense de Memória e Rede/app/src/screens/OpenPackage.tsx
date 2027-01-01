import { CircleNotch, FolderOpen } from '@phosphor-icons/react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { analyzePackage } from '../backend';
import type { Analysis } from '../analysis';

/** Pede a senha e analisa. A senha some junto com a janela. */
export function OpenPackage({ path, onOpen, onClose }: { path: string; onOpen: (analysis: Analysis) => void; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const [password, setPassword] = useState('');
  const [network, setNetwork] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { dialog.current?.showModal(); }, []);
  useEffect(() => { if (error) input.current?.select(); }, [error]);

  async function open(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try { onOpen(await analyzePackage(path, password, network)); } catch (e) { setError(String(e)); setBusy(false); }
  }
  return (
    // Fechar no meio descartaria uma análise que já está terminando
    <dialog ref={dialog} aria-labelledby="open-title" onCancel={(e) => { if (busy) e.preventDefault(); }} onClose={onClose}>
      <form onSubmit={open}>
        <h2 id="open-title">Abrir pacote</h2>
        <code>{path}</code>
        <label htmlFor="package-password">Senha do pacote</label>
        <input ref={input} id="package-password" type="password" autoFocus autoComplete="off" value={password} readOnly={busy} aria-invalid={!!error} aria-describedby="open-help"
          onChange={(e) => { setPassword(e.target.value); setError(''); }} />
        <p id="open-help" className={error ? 'error' : 'hint'} role={error ? 'alert' : undefined}>{error || 'Deixe em branco se o pacote foi gravado sem proteção.'}</p>
        <label className="choice">
          <input type="checkbox" checked={network} disabled={busy} onChange={(e) => setNetwork(e.target.checked)} />
          <span><strong>Consultar país e dono dos IPs</strong><span>Envia os IPs externos ao seu DNS e ao whois.cymru.com. Não use em investigação sigilosa.</span></span>
        </label>
        <div className="actions end">
          <button type="button" className="button" disabled={busy} onClick={() => dialog.current?.close()}>Cancelar</button>
          <button className="button primary" disabled={busy}>{busy ? <><CircleNotch className="spin" size={18} />Analisando</> : <><FolderOpen size={20} />Analisar pacote</>}</button>
        </div>
      </form>
    </dialog>
  );
}
