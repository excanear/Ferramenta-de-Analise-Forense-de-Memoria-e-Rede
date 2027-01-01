// Painel, Achados, Explorador e Laudo com um pacote sintético: dados hostis, assinatura inválida e dez mil processos.
// Uso: node e2e/case.mjs [app.exe] [pasta das capturas]
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { check, withApp } from './harness.mjs';

const COUNT = 10_000;
const hostile = '<img src=x onerror="document.title=1">';
const bad = 'C:\\Users\\ana\\AppData\\Roaming\\Update\\updsvc.exe';
const process = (Pid, ParentPid, Name, rest = {}) => ({ Pid, ParentPid, Name, Path: `C:\\Program Files\\App\\${Pid % 50}.exe`, HasWindow: false, SignatureStatus: 'Valid', ...rest });
const evidence = {
  TimestampUtc: '2026-12-29T17:42:00Z',
  SystemInfo: { Hostname: 'FIN-07', Username: hostile, OsVersion: 'Windows 11', IsElevated: true },
  Processes: [
    process(4, 0, 'System', { Path: null }), process(812, 4, 'services.exe'),
    process(6124, 812, 'updsvc.exe', { Path: bad, SignatureStatus: 'NotSigned', Sha256: 'AB'.repeat(32) }),
    process(7340, 6124, 'powershell.exe', { Path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', CommandLine: 'powershell -w hidden -File C:\\x.ps1' }),
    process(7341, 6124, hostile),
    ...Array.from({ length: COUNT - 5 }, (_, i) => process(20_000 + i, i % 7 ? 20_000 + i - 1 - (i % 3) : 812, `proc${i}.exe`)),
  ],
  Connections: [
    { Pid: 6124, ProcessName: 'updsvc.exe', Protocol: 'TCP', LocalAddress: '10.0.0.5', LocalPort: 50111, RemoteAddress: '8.8.8.8', RemotePort: 8443, State: 'Established' },
    ...Array.from({ length: COUNT - 1 }, (_, i) => ({ Pid: 20_000 + i, ProcessName: `proc${i}.exe`, Protocol: 'TCP', LocalAddress: '10.0.0.5', LocalPort: 1024 + (i % 60_000), RemoteAddress: '10.0.0.9', RemotePort: 445, State: 'Established' })),
  ],
  Registry: { RunKeys: [{ Hive: 'HKCU', KeyPath: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run', Name: 'Upd', Value: `"${bad}" -s` }], Services: [{ Name: 'UpdSvc', ImagePath: `${bad} -service`, StartType: 2 }] },
  ScheduledTasks: [{ TaskPath: '\\UpdateCheck', Name: 'UpdateCheck', Enabled: true, ExecPath: bad, Arguments: '' }],
  WmiSubscriptions: [{ FilterName: 'F', FilterQuery: 'SELECT *', ConsumerName: 'C', ConsumerType: 'CommandLineEventConsumer', CommandLine: bad }],
  StartupItems: [], IfeoEntries: [], AppInit: { LoadAppInitDlls: false }, Limitations: ['Item negado'],
};
/** Formato v2 sem proteção, descrito no README, com um bloco de assinatura que não confere. */
function pack(json) {
  const content = Buffer.from(JSON.stringify(json));
  const header = Buffer.alloc(38);
  header.write('FPKG'); header[4] = 2; header.writeInt32LE(content.length, 34);
  const signature = Buffer.alloc(24, 7); signature.writeInt32LE(20, 0);
  return Buffer.concat([header, content, signature]);
}

await withApp(async ({ page, work, button, title, inspect }) => {
  /** Inclui o que uma execução interrompida tenha deixado. */
  async function forget() {
    await page.getByText('Casos recentes').waitFor();
    await page.waitForTimeout(300);
    for (let left = await button('Tirar FIN-07 da lista').count(); left > 0; left--) {
      await button('Tirar FIN-07 da lista').first().click();
      await page.waitForFunction((n) => document.querySelectorAll('[aria-label="Tirar FIN-07 da lista"]').length === n, left - 1);
    }
  }
  await forget();
  const path = join(work, 'sintetico.fpkg');
  writeFileSync(path, pack(evidence));
  // A janela de escolher arquivo é do Windows; o teste entra no passo seguinte, com o caminho já escolhido
  await page.evaluate((path) => window.__TAURI_INTERNALS__.invoke('analyze_package', { path, password: '', network: false }), path);
  await page.reload();
  await button(/FIN-07/).first().click();
  await title('Abrir pacote').waitFor();
  await inspect('abrir');
  const began = Date.now();
  await button('Analisar pacote').click();

  console.log('== Painel');
  await title('updsvc.exe aparece em 6 dos 7 achados').waitFor({ timeout: 30_000 });
  check(`dez mil processos abertos em ${Date.now() - began} ms`, Date.now() - began < 10_000);
  check('a linha de custódia rompe na assinatura inválida', await page.locator('.custody [data-state=broken]').getByText('Assinatura inválida').isVisible());
  check('o que faltou aparece', await page.getByText('Item negado').isVisible());
  await inspect('painel');
  await button(/Serviço automático em pasta de usuário/).first().click();

  console.log('== Achados');
  await title('Achados').waitFor();
  check('abre o achado escolhido no Painel', await page.locator('.detail h2').textContent() === 'Serviço automático em pasta de usuário');
  await page.locator('.finding-list [aria-current]').focus();
  await page.keyboard.press('Home');
  await page.keyboard.press('ArrowDown');
  check('a seta muda o achado e leva o foco', await page.evaluate(() => document.activeElement.getAttribute('aria-current') === 'true'));
  await page.getByLabel('Buscar nos achados').fill('persistencia');
  check('busca sem acento', await page.getByText('4 de 7 achados').isVisible());
  await page.getByLabel('Buscar nos achados').fill('hidden');
  await title('PowerShell codificado, oculto ou baixando conteúdo').waitFor();
  check('mostra quem iniciou o processo', (await page.locator('.lineage').innerText()).replace(/\s+/g, ' ') === 'System 4 services.exe 812 updsvc.exe 6124 powershell.exe 7340', await page.locator('.lineage').innerText());
  await inspect('achados');
  await button('Ver no Explorador').click();

  console.log('== Explorador');
  const grid = page.getByRole('treegrid', { name: 'Processos' });
  const selected = page.locator('.table-row[aria-selected=true]');
  check('abre no processo do achado', (await selected.textContent()).includes('7340'));
  check('só desenha as linhas visíveis', await page.locator('.table-row').count() < 80);
  check('o leitor de tela sabe o total', await grid.getAttribute('aria-rowcount') === `${COUNT + 1}`);
  await inspect('processos');
  await grid.focus();
  await page.keyboard.press('ArrowUp');
  check('seta para cima vai ao processo pai', (await selected.textContent()).includes('6124'), await selected.textContent());
  await page.keyboard.press('ArrowLeft');
  check('seta para a esquerda fecha o ramo', await selected.getAttribute('aria-expanded') === 'false' && await page.getByText('7340', { exact: true }).count() === 0);
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('End');
  check('End chega à última linha', await selected.getAttribute('aria-rowindex') === `${COUNT + 1}` && await selected.isVisible());

  const frames = await page.evaluate(async () => {
    const table = document.querySelector('.table'); const times = []; let last = performance.now();
    for (let i = 0; i < 60; i++) { table.scrollTop = (i * 5000) % table.scrollHeight; await new Promise(requestAnimationFrame); const now = performance.now(); times.push(now - last); last = now; }
    return times.sort((a, b) => a - b)[56];
  });
  check(`rolagem fluida: 95% dos quadros em até ${Math.round(frames)} ms`, frames < 50);
  const timed = async (action) => { const t = Date.now(); await action(); return Date.now() - t; };
  const search = await timed(async () => { await page.getByLabel('Buscar em processos').fill('proc9994'); await page.getByText('1 de 10.000').waitFor(); });
  check(`busca em ${search} ms`, search < 1000);
  await page.getByLabel('Buscar em processos').fill('');
  const sorting = await timed(async () => { await button('PID').click(); await page.locator('[aria-sort=ascending]').waitFor(); });
  check(`ordenação em ${sorting} ms`, sorting < 1500);
  await button(/^Só com achado/).click();
  check('filtro de achados', await page.getByText('2 de 10.000').isVisible());
  await button(/^Só com achado/).click();

  await page.getByLabel('Buscar em processos').fill('onerror');
  check('HTML vindo do pacote aparece como texto', await title(hostile).isVisible() && await page.locator('main img').count() === 0 && await page.title() !== '1');

  await button(/^Conexões/).click();
  check('a conexão mostra o próprio achado', await page.locator('.linked').textContent() === 'Processo sem janela conectado a um IP externo em porta incomum');
  await inspect('conexoes');
  await button('Ver o processo').click();
  check('da conexão para o processo', (await selected.textContent()).includes('6124'));
  await button(/^Persistência/).click();
  check('as quatro entradas têm achado', await page.locator('.table-row .severity').count() === 4);
  await inspect('persistencia');
  await page.locator('.linked').click();
  check('da evidência para o achado', await page.locator('.detail').isVisible());

  console.log('== Laudo');
  await button('Laudo').click();
  const target = page.getByLabel('Onde gravar', { exact: true });
  check('sugere gravar ao lado do pacote', await target.inputValue() === join(work, 'sintetico-laudo'));
  await page.getByLabel(/^PDF/).click();
  await button('Exportar laudo').click();
  check('sem formato não exporta', await page.getByText('Escolha ao menos um formato.').isVisible());
  for (const format of [/^PDF/, /^JSON/, /^CSV/]) await page.getByLabel(format).click();
  await target.fill('laudo');
  await button('Exportar laudo').click();
  check('destino incompleto: o foco vai para o campo', await page.evaluate(() => document.activeElement.id) === 'report-path');
  const base = join(work, 'laudos', 'caso.v1');
  await target.fill(`${base}.pdf`);
  const wrote = await timed(async () => { await button('Exportar laudo').click(); await title('Arquivos gravados').waitFor({ timeout: 60_000 }); });
  check(`três arquivos em ${wrote} ms`, readdirSync(join(work, 'laudos')).join() === 'caso.v1.csv,caso.v1.json,caso.v1.pdf', readdirSync(join(work, 'laudos')).join());
  const pdf = readFileSync(`${base}.pdf`);
  check('o SHA-256 na tela é o do arquivo', pdf.subarray(0, 5).toString() === '%PDF-' && await page.getByText(createHash('sha256').update(pdf).digest('hex').toUpperCase()).isVisible());
  check('os achados são os da tela', JSON.parse(readFileSync(`${base}.json`, 'utf8')).length === 7);
  check('a linha de custódia chega ao laudo', await page.locator('.custody li').last().getAttribute('data-state') === 'done');
  await inspect('laudo');
  const before = statSync(`${base}.pdf`).mtimeMs;
  await button('Exportar laudo').click();
  await page.getByText(/Estes arquivos já existem/).waitFor();
  check('não substitui sem perguntar', statSync(`${base}.pdf`).mtimeMs === before);
  await button('Substituir').click();
  await title('Arquivos gravados').waitFor({ timeout: 60_000 });
  check('substitui quando a pessoa confirma', statSync(`${base}.pdf`).mtimeMs > before && !existsSync(`${base}.pdf.parcial`));
  const refused = await page.evaluate((path) => window.__TAURI_INTERNALS__.invoke('show_report', { path, folder: true }).then(() => '', String), path);
  check('só abre o que o caso exportou', refused.includes('não saiu do caso'), refused);

  await button('Início').click();
  const closed = await page.evaluate((base) => window.__TAURI_INTERNALS__.invoke('export_report', { base, formats: ['pdf'], overwrite: true }).then(() => '', String), base);
  check('ao sair do caso, a análise deixa a memória', closed.includes('Nenhum caso aberto'), closed);
  await forget();
  check('o caso sai da lista', await page.getByText('FIN-07').count() === 0);
});
