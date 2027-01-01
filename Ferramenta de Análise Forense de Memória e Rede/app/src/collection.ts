import type { StepEvent, SystemInfo } from './backend';

/** Mesma ordem em que o coletor trabalha. */
export const items = [
  { id: 'processes', name: 'Processos', about: 'Programas em execução, com caminho, hash, assinatura e quem os iniciou' },
  { id: 'connections', name: 'Conexões de rede', about: 'Portas abertas e endereços com que o computador está falando' },
  { id: 'registry', name: 'Registro', about: 'Chaves Run e serviços que iniciam com o Windows' },
  { id: 'tasks', name: 'Tarefas agendadas', about: 'O que o Agendador executa e com qual conta' },
  { id: 'wmi', name: 'Assinaturas WMI', about: 'Comandos disparados por eventos do sistema' },
  { id: 'startup', name: 'Itens de inicialização', about: 'Arquivos nas pastas Inicializar' },
  { id: 'ifeo', name: 'IFEO', about: 'Programas trocados por outro na hora de abrir' },
  { id: 'appinit', name: 'AppInit_DLLs', about: 'DLLs carregadas em todo programa com janela' },
] as const;
export type ItemId = (typeof items)[number]['id'];
export type Protection = 'encrypted' | 'hmac' | 'none';

export const protections: { id: Protection; name: string; about: string }[] = [
  { id: 'encrypted', name: 'Criptografar', about: 'Só abre com a senha, e qualquer alteração é detectada. Recomendado.' },
  { id: 'hmac', name: 'Só proteger contra alteração', about: 'Qualquer pessoa lê o conteúdo; a senha serve para conferir a integridade.' },
  { id: 'none', name: 'Sem proteção', about: 'Qualquer pessoa lê e altera o pacote sem deixar sinal.' },
];

export interface Form {
  name: string;
  items: ItemId[];
  protection: Protection;
  password: string;
  repeated: string;
  sign: boolean;
  certificate: string;
  certificatePassword: string;
  output: string;
  /** Só é verdadeiro quando o próprio Windows perguntou se podia substituir. */
  overwrite: boolean;
  openCopy: boolean;
}

export interface PackageInfo {
  path: string; size: number; protection: string; signer: string | null; fingerprint: string | null; limitations: string[];
}

const two = (n: number) => String(n).padStart(2, '0');

export function newForm(system: Pick<SystemInfo, 'host' | 'documents'>, now = new Date()): Form {
  const stamp = `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}-${two(now.getHours())}${two(now.getMinutes())}`;
  return {
    name: system.host, items: items.map((i) => i.id), protection: 'encrypted', password: '', repeated: '',
    sign: false, certificate: '', certificatePassword: '',
    output: `${system.documents}\\Evidencias\\${system.host}-${stamp}.fpkg`, overwrite: false, openCopy: false,
  };
}

/** Unidade ou compartilhamento de rede. */
export const isFullPath = (path: string) => /^([a-z]:\\|\\\\[^\\]+\\[^\\]+\\)/i.test(path.trim());

export type Errors = Partial<Record<keyof Form, string>>;

/** Um validador por passo, na ordem da tela. */
export const validators: ((form: Form) => Errors)[] = [
  (f) => (f.items.length ? {} : { items: 'Escolha ao menos uma evidência.' }),
  (f) => {
    const errors: Errors = {};
    if (f.protection !== 'none') {
      if (!f.password) errors.password = 'Defina uma senha para o pacote.';
      else if (f.password !== f.repeated) errors.repeated = 'As duas senhas estão diferentes.';
    }
    if (f.sign && !f.certificate) errors.certificate = 'Escolha o certificado ou desligue a assinatura.';
    return errors;
  },
  (f) => {
    const errors: Errors = {};
    const output = f.output.trim();
    if (!f.name.trim()) errors.name = 'Dê um nome ao caso.';
    if (!isFullPath(output)) errors.output = 'Informe o caminho completo, começando pela unidade. Exemplo: E:\\Evidencias\\caso.fpkg';
    else if (!/[^\\]\.fpkg$/i.test(output)) errors.output = 'O nome do arquivo precisa terminar em .fpkg.';
    return errors;
  },
];

export interface Strength { level: 0 | 1 | 2 | 3; label: string }

/** Estimativa simples: tamanho pesa mais que símbolos, e repetição ou sequência não conta. */
export function strength(password: string): Strength {
  const useful = [...password].filter((c, i, all) => {
    const step = i ? c.codePointAt(0)! - all[i - 1].codePointAt(0)! : 9;
    return Math.abs(step) > 1;
  }).length;
  const alphabet = [/[a-z]/, /[A-Z]/, /\d/, /[^a-zA-Z\d]/].reduce((sum, r, i) => sum + (r.test(password) ? [26, 26, 10, 33][i] : 0), 0);
  const bits = useful * Math.log2(alphabet || 1);
  if (!password) return { level: 0, label: '' };
  if (bits < 45 || /senha|password|admin/i.test(password) && bits < 80) return { level: 1, label: 'Fraca: aumente o tamanho. Uma frase com quatro ou mais palavras funciona bem.' };
  if (bits < 70) return { level: 2, label: 'Razoável: mais alguns caracteres a deixam forte.' };
  return { level: 3, label: 'Forte.' };
}

export type StepState = { state: 'waiting' | 'running' | 'done' | 'failed' | 'skipped'; text?: string; ms?: number };
export interface Run {
  status: 'running' | 'cancelling' | 'done' | 'cancelled' | 'failed';
  steps: Record<ItemId, StepState>;
  startedAt: string;
  finishedAt?: string;
  package?: PackageInfo;
  error?: string;
}

export const newRun = (form: Form, startedAt: string): Run => ({
  status: 'running',
  startedAt,
  steps: Object.fromEntries(items.map((i) => [i.id, { state: form.items.includes(i.id) ? 'waiting' : 'skipped' }])) as Run['steps'],
});

export function withStep(run: Run, event: StepEvent): Run {
  const state = event.state === 'start' ? 'running' : event.state;
  return { ...run, steps: { ...run.steps, [event.step]: { state, text: event.text ?? undefined, ms: event.ms } } };
}

export type Stage = { name: string; note: string; state: 'done' | 'absent' | 'pending' | 'active' | 'broken'; afterBreak?: boolean };

/** A linha de custódia só preenche o que já aconteceu de verdade. */
export function custody(run: Run): Stage[] {
  const collected = Object.values(run.steps).every((s) => s.state !== 'waiting' && s.state !== 'running');
  const p = run.package;
  const active = run.status === 'running' || run.status === 'cancelling';
  const waiting = (on: boolean): Stage['state'] => (active && on ? 'active' : 'pending');
  return [
    collected ? { name: 'Coletado', note: formatUtc(run.startedAt), state: 'done' } : { name: 'Coletado', note: active ? 'Em andamento' : 'Interrompido', state: waiting(true) },
    !p ? { name: 'Protegido', note: active && collected ? 'Gravando o pacote' : 'Aguardando', state: waiting(collected) }
      : p.protection === 'None' ? { name: 'Sem proteção', note: 'Escolha de quem coletou', state: 'absent' }
        : { name: 'Protegido', note: p.protection === 'Encrypted' ? 'AES-256-GCM' : 'HMAC-SHA256', state: 'done' },
    !p ? { name: 'Assinado', note: 'Aguardando', state: 'pending' }
      : p.fingerprint ? { name: 'Assinado', note: `Certificado ${p.fingerprint.slice(0, 8)}…`, state: 'done' }
        : { name: 'Sem assinatura', note: 'Opcional', state: 'absent' },
    { name: 'Analisado', note: 'Ainda não analisado', state: 'pending' },
    { name: 'Laudo', note: 'Ainda não exportado', state: 'pending' },
  ];
}

const utc = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short', timeZone: 'UTC' });
export function formatUtc(iso: string) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? 'Data desconhecida' : `${utc.format(date).replace(',', '')} UTC`;
}
const number = new Intl.NumberFormat('pt-BR', { maximumFractionDigits: 1 });
export const formatSize = (bytes: number) => (bytes < 1024 ** 2 ? `${number.format(bytes / 1024)} KB` : `${number.format(bytes / 1024 ** 2)} MB`);
export const formatTime = (ms: number) => (ms < 1000 ? `${ms} ms` : `${number.format(ms / 1000)} s`);
