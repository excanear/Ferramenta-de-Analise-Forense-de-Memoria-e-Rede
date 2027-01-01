import { ArrowSquareOut, CircleNotch, Export, FloppyDisk, FolderOpen, LinkBreak, Warning } from '@phosphor-icons/react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { riskOf, type Analysis } from '../analysis';
import { chooseReport, exportReport, showReport } from '../backend';
import { formatSize } from '../collection';
import { CopyButton, Field, Logo } from '../parts';
import { formats, reportError, withoutExtension, type ReportFile, type ReportForm } from '../report';

const fileName = (path: string) => path.slice(path.lastIndexOf('\\') + 1);

interface Props { data: Analysis; form: ReportForm; files?: ReportFile[]; onChange: (form: ReportForm) => void; onExport: (files: ReportFile[]) => void }

export function Report({ data, form, files, onChange, onExport }: Props) {
  const [errors, setErrors] = useState<ReturnType<typeof reportError>>({});
  const [problem, setProblem] = useState('');
  const [existing, setExisting] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const body = useRef<HTMLFormElement>(null);
  const done = useRef<HTMLHeadingElement>(null);
  useEffect(() => { body.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(); }, [errors]);

  const set = (change: Partial<ReportForm>) => { onChange({ ...form, ...change }); setErrors({}); setProblem(''); setExisting([]); };
  async function save(overwrite: boolean) {
    const found = reportError(form);
    setErrors(found); setProblem(''); setExisting([]);
    if (Object.keys(found).length) return;
    setBusy(true);
    try {
      const result = await exportReport(withoutExtension(form.base), form.formats, overwrite);
      if (result.existing.length) setExisting(result.existing);
      else { onExport(result.files); setTimeout(() => done.current?.focus()); }
    } catch (error) {
      setProblem(String(error));
    }
    setBusy(false);
  }
  const show = (path: string, folder: boolean) => showReport(path, folder).catch((e) => setProblem(String(e)));
  const risk = riskOf(data.risk);

  return (
    <div className="report">
      <form ref={body} onSubmit={(e: FormEvent) => { e.preventDefault(); save(false); }} noValidate>
        <h1>Laudo</h1>
        <p className="intro">Os arquivos saem desta análise, com os mesmos achados que você vê aqui.</p>
        {data.package.signature === 'INVALID' && <p className="warning"><LinkBreak size={20} />A assinatura deste pacote é inválida, e o PDF vai dizer isso em destaque.</p>}

        <fieldset className="choices">
          <legend>Formatos</legend>
          {errors.formats && <p className="error" role="alert">{errors.formats}</p>}
          {formats.map((f) => (
            <label key={f.id} className="choice">
              <input type="checkbox" checked={form.formats.includes(f.id)} aria-invalid={!!errors.formats} disabled={busy}
                onChange={() => set({ formats: formats.map((x) => x.id).filter((x) => (x === f.id) !== form.formats.includes(x)) })} />
              <span><strong>{f.name}</strong><span>{f.about}</span></span>
            </label>
          ))}
        </fieldset>

        <Field id="report-path" label="Onde gravar" error={errors.base} help="Sem a extensão. Os arquivos não têm senha: quem tiver acesso à pasta lê tudo.">
          {(aria) => (
            <div className="with-button">
              <input {...aria} className="mono" spellCheck={false} disabled={busy} value={form.base} onChange={(e) => set({ base: e.target.value })} />
              <button type="button" className="icon-button" aria-label="Escolher onde gravar" title="Escolher onde gravar" disabled={busy}
                onClick={async () => { const path = await chooseReport(form.base); if (path) set({ base: withoutExtension(path) }); }}><FloppyDisk size={20} /></button>
            </div>
          )}
        </Field>

        {existing.length > 0 && (
          <div className="warning" role="alert">
            <Warning size={20} />
            <div>
              <p>{existing.length === 1 ? 'Este arquivo já existe' : 'Estes arquivos já existem'}: {existing.map(fileName).join(', ')}. Nada foi gravado.</p>
              <button type="button" className="link" onClick={() => save(true)}>Substituir</button>
            </div>
          </div>
        )}
        {problem && <p className="warning" role="alert"><Warning size={20} />{problem}</p>}
        <div className="actions">
          <button className="button primary" disabled={busy}>{busy ? <><CircleNotch className="spin" size={20} />Gerando</> : <><Export size={20} />Exportar laudo</>}</button>
        </div>

        {files && !busy && (
          <section className="exported">
            <h2 ref={done} tabIndex={-1}>{files.length === 1 ? 'Arquivo gravado' : 'Arquivos gravados'}</h2>
            <p className="hint">Guarde o SHA-256: com ele, qualquer pessoa confere se o arquivo mudou.</p>
            <ul>
              {files.map((f) => (
                <li key={f.path}>
                  <strong>{fileName(f.path)}</strong> <span className="hint">{formatSize(f.size)}</span>
                  <code>{f.sha256}</code>
                  <div className="actions">
                    {f.path.endsWith('.pdf') && <button type="button" className="button quiet" onClick={() => show(f.path, false)}><ArrowSquareOut size={16} />Abrir</button>}
                    <button type="button" className="button quiet" onClick={() => show(f.path, true)}><FolderOpen size={16} />Mostrar na pasta</button>
                    <CopyButton text={f.sha256} label="Copiar SHA-256" />
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}
      </form>

      {/* Miniatura da capa; o conteúdo já está no Painel */}
      <div className="sheet" aria-hidden="true">
        <div>
          <span className="sheet-brand"><Logo />DFIR Forensics Toolkit</span>
          <span>Laudo de análise forense</span>
          <strong>{data.evidence.SystemInfo.Hostname ?? '-'}</strong>
          <span className="sheet-risk" data-severity={risk.severity}>{risk.label}</span>
        </div>
      </div>
    </div>
  );
}
