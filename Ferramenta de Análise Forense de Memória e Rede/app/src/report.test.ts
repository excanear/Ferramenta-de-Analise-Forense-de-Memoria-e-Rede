import { expect, test } from 'vitest';
import { newReport, reportError, withoutExtension } from './report';

test('o laudo nasce ao lado do pacote', () => {
  expect(newReport('E:\\Casos\\FIN.07.fpkg').base).toBe('E:\\Casos\\FIN.07-laudo');
  expect(withoutExtension(' E:\\a.v1.PDF ')).toBe('E:\\a.v1');
});

test('recusa destino incompleto', () => {
  expect(reportError({ formats: [], base: 'E:\\a' }).formats).toBeTruthy();
  for (const base of ['', 'laudo', 'E:\\', 'E:\\Casos\\']) expect(reportError({ formats: ['pdf'], base }).base, base).toBeTruthy();
  expect(reportError({ formats: ['pdf'], base: '\\\\servidor\\casos\\a' })).toEqual({});
});
