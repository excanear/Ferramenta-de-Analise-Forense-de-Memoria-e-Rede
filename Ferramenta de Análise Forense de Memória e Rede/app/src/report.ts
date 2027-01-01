import { isFullPath } from './collection';

export type ReportFormat = 'pdf' | 'json' | 'csv';
export interface ReportFile { path: string; size: number; sha256: string }
/** Com existing preenchido, nada foi gravado. */
export interface Report { files: ReportFile[]; existing: string[] }
export interface ReportForm { formats: ReportFormat[]; base: string }

export const formats: { id: ReportFormat; name: string; about: string }[] = [
  { id: 'pdf', name: 'PDF', about: 'O laudo completo: resumo, integridade, achados e todas as evidências' },
  { id: 'json', name: 'JSON', about: 'Só os achados, para outras ferramentas' },
  { id: 'csv', name: 'CSV', about: 'Só os achados, para abrir em uma planilha' },
];

/** Ao lado do pacote, com o mesmo nome. */
export const newReport = (pack: string): ReportForm => ({ formats: ['pdf'], base: `${pack.replace(/\.fpkg$/i, '')}-laudo` });

/** A extensão vem do formato. Tira a que a pessoa tenha digitado, mas não outros pontos do nome. */
export const withoutExtension = (path: string) => path.trim().replace(/\.(pdf|json|csv)$/i, '');

export function reportError({ formats, base }: ReportForm): { formats?: string; base?: string } {
  if (!formats.length) return { formats: 'Escolha ao menos um formato.' };
  if (!isFullPath(base) || /\\$/.test(withoutExtension(base))) return { base: 'Informe o caminho completo, com o nome. Exemplo: E:\\Laudos\\caso-001' };
  return {};
}
