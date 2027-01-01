import { ArrowLeft, Certificate, Eye, EyeSlash, FloppyDisk, Scan, Warning } from '@phosphor-icons/react';
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { chooseCertificate, chooseOutput } from '../backend';
import { items, protections, strength, validators, type Errors, type Form, type ItemId } from '../collection';

interface Props { form: Form; elevated: boolean; onChange: (form: Form) => void; onStart: () => void; onLeave: () => void }
type StepProps = { form: Form; errors: Errors; set: (change: Partial<Form>) => void };

const titles = ['Evidências', 'Proteção', 'Destino'];

export function Collect({ form, elevated, onChange, onStart, onLeave }: Props) {
  const [step, setStep] = useState(0);
  const [errors, setErrors] = useState<Errors>({});
  const body = useRef<HTMLFormElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => { heading.current?.focus(); }, [step]);
  useEffect(() => { body.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus(); }, [errors]);

  const set = (change: Partial<Form>) => {
    onChange({ ...form, ...change });
    setErrors((e) => Object.fromEntries(Object.entries(e).filter(([field]) => !(field in change))));
  };
  /** Vai até o passo pedido ou para no primeiro com problema. */
  function go(target: number) {
    for (let i = 0; i < target; i++) {
      const found = validators[i](form);
      if (Object.keys(found).length) { setStep(i); setErrors(found); return; }
    }
    setErrors({});
    if (target === titles.length) onStart(); else setStep(target);
  }
  function submit(event: FormEvent) { event.preventDefault(); go(step + 1); }

  const Current = [Evidence, ProtectionStep, Target][step];
  const summary = [
    form.items.length === items.length ? 'Todas as 8' : `${form.items.length} de ${items.length}`,
    `${{ encrypted: 'Criptografado', hmac: 'Aberto, com HMAC', none: 'Sem proteção' }[form.protection]}, ${form.sign ? 'assinado' : 'sem assinatura'}`,
    form.output.slice(form.output.lastIndexOf('\\') + 1) || 'A definir',
  ];
  return (
    <main className="collect">
      <aside className="steps">
        <h1>Nova coleta</h1>
        <ol>
          {titles.map((title, i) => (
            <li key={title}>
              <button onClick={() => go(i)} aria-current={i === step ? 'step' : undefined}>
                <span className="number">{i + 1}</span><span><strong>{title}</strong><span>{summary[i]}</span></span>
              </button>
            </li>
          ))}
        </ol>
        {!elevated && <p className="hint"><Warning size={18} />Sem administrador, parte das evidências pode faltar. Isso fica registrado no pacote.</p>}
      </aside>

      <form ref={body} className="panel" onSubmit={submit} noValidate>
        <div className="panel-body">
          <h2 ref={heading} tabIndex={-1}>{['O que coletar', 'Como proteger o pacote', 'Onde gravar'][step]}</h2>
          <Current form={form} errors={errors} set={set} />
        </div>
        <footer className="actions">
          <button type="button" className="button" onClick={() => (step ? go(step - 1) : onLeave())}><ArrowLeft size={18} />Voltar</button>
          <button className="button primary">{step < 2 ? 'Continuar' : <><Scan size={20} />Iniciar coleta</>}</button>
        </footer>
      </form>
    </main>
  );
}

function Evidence({ form, errors, set }: StepProps) {
  const all = form.items.length === items.length;
  const toggle = (id: ItemId) =>
    set({ items: items.map((i) => i.id).filter((i) => (i === id ? !form.items.includes(i) : form.items.includes(i))) });
  return (
    <fieldset className="choices" aria-describedby={errors.items && 'items-error'}>
      <legend className="sr-only">Evidências</legend>
      <div className="choices-head">
        <p>O que você desmarcar fica registrado no pacote como não coletado.</p>
        <button type="button" className="link" onClick={() => set({ items: all ? [] : items.map((i) => i.id) })}>{all ? 'Desmarcar todas' : 'Marcar todas'}</button>
      </div>
      {errors.items && <p id="items-error" className="error" role="alert">{errors.items}</p>}
      <div className="grid">
        {items.map((i) => (
          <label key={i.id} className="choice">
            <input type="checkbox" checked={form.items.includes(i.id)} aria-invalid={!!errors.items} onChange={() => toggle(i.id)} />
            <span><strong>{i.name}</strong><span>{i.about}</span></span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function ProtectionStep({ form, errors, set }: StepProps) {
  const [visible, setVisible] = useState(false);
  const force = strength(form.password);
  const type = visible ? 'text' : 'password';
  return (
    <>
      <fieldset className="choices">
        <legend className="sr-only">Proteção</legend>
        {protections.map((p) => (
          <label key={p.id} className="choice">
            <input type="radio" name="protection" checked={form.protection === p.id} onChange={() => set({ protection: p.id })} />
            <span><strong>{p.name}</strong><span>{p.about}</span></span>
          </label>
        ))}
      </fieldset>

      {form.protection !== 'none' && (
        <div className="pair">
          <Field id="password" label="Senha do pacote" error={errors.password}
            help={force.label || 'Quem for analisar vai precisar dela. Não há como recuperar.'}>
            {(aria) => (
              <div className="with-button">
                <input {...aria} type={type} autoComplete="off" spellCheck={false} value={form.password} onChange={(e) => set({ password: e.target.value })} />
                <button type="button" className="icon-button" onClick={() => setVisible(!visible)} aria-label={visible ? 'Esconder senhas' : 'Mostrar senhas'}>
                  {visible ? <EyeSlash size={20} /> : <Eye size={20} />}
                </button>
              </div>
            )}
          </Field>
          <Field id="repeated" label="Repita a senha" error={errors.repeated}>
            {(aria) => <input {...aria} type={type} autoComplete="off" spellCheck={false} value={form.repeated} onChange={(e) => set({ repeated: e.target.value })} />}
          </Field>
          <span className="strength" data-level={force.level} aria-hidden="true"><i /><i /><i /></span>
        </div>
      )}

      <div className="option">
        <label className="choice">
          <input type="checkbox" checked={form.sign} onChange={(e) => set({ sign: e.target.checked })} />
          <span><strong>Assinar com um certificado digital</strong><span>Prova quem gerou o pacote. Precisa de um arquivo .pfx ou .p12.</span></span>
        </label>
        {form.sign && (
          <div className="pair">
            <Field id="certificate" label="Certificado" error={errors.certificate}>
              {(aria) => (
                <div className="with-button">
                  <input {...aria} spellCheck={false} placeholder="C:\Certificados\perito.pfx" value={form.certificate} onChange={(e) => set({ certificate: e.target.value })} />
                  <button type="button" className="icon-button" aria-label="Escolher certificado" title="Escolher certificado"
                    onClick={async () => { const path = await chooseCertificate(); if (path) set({ certificate: path }); }}><Certificate size={20} /></button>
                </div>
              )}
            </Field>
            <Field id="certificatePassword" label="Senha do certificado">
              {(aria) => <input {...aria} type={type} autoComplete="off" value={form.certificatePassword} onChange={(e) => set({ certificatePassword: e.target.value })} />}
            </Field>
          </div>
        )}
      </div>
    </>
  );
}

function Target({ form, errors, set }: StepProps) {
  return (
    <>
      <Field id="name" label="Nome do caso" error={errors.name} help="Aparece só na sua lista de casos recentes.">
        {(aria) => <input {...aria} value={form.name} maxLength={80} onChange={(e) => set({ name: e.target.value })} />}
      </Field>
      <Field id="output" label="Arquivo do pacote" error={errors.output}
        help="Prefira um pendrive ou disco externo: gravar no computador investigado pode apagar vestígios.">
        {(aria) => (
          <div className="with-button">
            <input {...aria} className="mono" spellCheck={false} value={form.output} onChange={(e) => set({ output: e.target.value, overwrite: false })} />
            <button type="button" className="icon-button" aria-label="Escolher onde gravar" title="Escolher onde gravar"
              onClick={async () => { const path = await chooseOutput(form.output); if (path) set({ output: path, overwrite: true }); }}><FloppyDisk size={20} /></button>
          </div>
        )}
      </Field>
      <div className="option">
        <label className="choice">
          <input type="checkbox" checked={form.openCopy} onChange={(e) => set({ openCopy: e.target.checked })} />
          <span><strong>Gravar também uma cópia em JSON</strong><span>Fica ao lado do pacote, sem nenhuma proteção. Use só se outra ferramenta precisar dela.</span></span>
        </label>
        {form.openCopy && <p className="warning"><Warning size={20} />Qualquer pessoa com acesso à pasta vai ler processos, usuários e conexões deste computador.</p>}
      </div>
    </>
  );
}

type Aria = { id: string; 'aria-invalid': boolean; 'aria-describedby': string };
function Field({ id, label, help, error, children }: { id: string; label: string; help?: string; error?: string; children: (aria: Aria) => ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children({ id, 'aria-invalid': !!error, 'aria-describedby': `${id}-help` })}
      <p id={`${id}-help`} className={error ? 'error' : 'hint'} role={error ? 'alert' : undefined}>{error ?? help}</p>
    </div>
  );
}
