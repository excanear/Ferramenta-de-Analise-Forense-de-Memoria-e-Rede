import { expect, test } from 'vitest';
import { custody, formatSize, formatUtc, newForm, newRun, strength, validators, withStep, type PackageInfo } from './collection';

const form = newForm({ host: 'PC-01', documents: 'C:\\Users\\a\\Documents' }, new Date(2026, 0, 5, 9, 7));
const pack: PackageInfo = { path: 'C:\\a.fpkg', size: 10, protection: 'Encrypted', signer: null, fingerprint: null, limitations: [] };

test('o formulário novo sugere um destino único por minuto e coleta tudo', () => {
  expect(form.output).toBe('C:\\Users\\a\\Documents\\Evidencias\\PC-01-2026-01-05-0907.fpkg');
  expect(form.items).toHaveLength(8);
  expect(form.overwrite).toBe(false);
});

test('cada passo aponta o campo com problema', () => {
  const [evidence, protection, target] = validators;
  expect(evidence({ ...form, items: [] })).toHaveProperty('items');
  expect(protection(form)).toHaveProperty('password');
  expect(protection({ ...form, password: 'a', repeated: 'b' })).toHaveProperty('repeated');
  expect(protection({ ...form, password: 'a', repeated: 'a' })).toEqual({});
  expect(protection({ ...form, protection: 'none', sign: true })).toEqual({ certificate: expect.any(String) });
  for (const output of ['caso.fpkg', 'C:caso.fpkg', 'C:\\caso.zip', 'C:\\.fpkg', '']) expect(target({ ...form, output })).toHaveProperty('output');
  for (const output of ['E:\\Evidências\\caso 1.fpkg', '\\\\srv\\provas\\x.FPKG']) expect(target({ ...form, output })).toEqual({});
});

test('força da senha', () => {
  const levels = ['', 'aaaaaaaaaaaaaaaa', '12345678901234', 'Senha@1', 'kT9#vLq2x', 'girafa lenta come telha'].map((p) => strength(p).level);
  expect(levels).toEqual([0, 1, 1, 1, 2, 3]);
});

test('a linha de custódia só avança com o que aconteceu', () => {
  let run = newRun({ ...form, items: ['ifeo'] }, '2026-01-05T12:00:00Z');
  expect(custody(run)[0].state).toBe('active');
  run = withStep(run, { event: 'step', step: 'ifeo', state: 'start', text: null, ms: 0 });
  expect(run.steps.ifeo.state).toBe('running');
  run = withStep(run, { event: 'step', step: 'ifeo', state: 'failed', text: 'acesso negado', ms: 3 });
  expect(custody(run).map((s) => s.state)).toEqual(['done', 'active', 'pending', 'pending', 'pending']);
  const finished = { ...run, status: 'done' as const };
  expect(custody({ ...finished, package: pack }).map((s) => s.state)).toEqual(['done', 'done', 'absent', 'pending', 'pending']);
  expect(custody({ ...finished, package: { ...pack, protection: 'None', fingerprint: 'ABCDEF0123' } }).map((s) => s.state)).toEqual(['done', 'absent', 'done', 'pending', 'pending']);
});

test('formatos', () => {
  expect(formatUtc('2026-01-05T12:00:00Z')).toBe('05/01/2026 12:00 UTC');
  expect(formatUtc('x')).toBe('Data desconhecida');
  expect(formatSize(1661)).toBe('1,6 KB');
});
