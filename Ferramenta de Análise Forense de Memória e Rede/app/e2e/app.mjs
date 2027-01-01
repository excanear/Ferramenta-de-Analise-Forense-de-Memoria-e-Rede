// Abre o aplicativo de verdade, controla a janela pelo WebView2 e faz coletas neste computador.
// Uso: node e2e/app.mjs <app.exe> [pasta das capturas]. Os pacotes ficam em uma pasta temporária, apagada no fim.
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { chromium } from 'playwright-core';

const exe = resolve(process.argv[2] ?? '../../target/release/dfir-forensics-toolkit.exe');
const shots = process.argv[3] && resolve(process.argv[3]);
if (shots) mkdirSync(shots, { recursive: true });
const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');
const work = mkdtempSync(join(tmpdir(), 'dfir-app-'));
const names = ['E2E completo', 'E2E cancelado', 'E2E certificado'];
let failures = 0;
const check = (name, ok, extra = '') => { console.log(`${ok ? 'ok   ' : 'FALHA'} ${name}${ok ? '' : ` ${extra}`}`); if (!ok) failures++; };

const powershell = (command) => new Promise((done) => {
  const ps = spawn('powershell.exe', ['-NoProfile', '-Command', command]);
  let out = ''; ps.stdout.on('data', (d) => { out += d; }); ps.once('close', () => done(out.trim()));
});
// Como administrador, o WebView2 ignora a variável de ambiente; aí a porta vem de uma política do sistema (veja o ci.yml)
const port = process.env.DFIR_E2E_PORT ?? await new Promise((done) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => done(port)); }); });
const app = spawn(exe, { env: { ...process.env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}` } });
const exited = new Promise((done) => app.once('exit', done));
let browser;
try {
  for (let i = 0; !browser; i++) {
    try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); } catch (e) { if (i > 60) throw e; await new Promise((r) => setTimeout(r, 500)); }
  }
  const page = browser.contexts()[0].pages()[0] ?? await browser.contexts()[0].waitForEvent('page');
  page.setDefaultTimeout(10_000);
  const problems = [];
  page.on('pageerror', (e) => problems.push(e.message));
  page.on('console', (m) => m.type() === 'error' && problems.push(m.text()));
  await page.waitForURL(/tauri/);
  await page.reload();
  const button = (name) => page.getByRole('button', { name });
  const title = (name) => page.getByRole('heading', { name });

  /** Acessibilidade nos dois temas; conteúdo cortado e capturas em 100%, 150% e 200% de escala. */
  async function inspect(name) {
    const cdp = await page.context().newCDPSession(page);
    for (const theme of ['dark', 'light']) {
      await page.evaluate((t) => { document.documentElement.dataset.theme = t; }, theme);
      await page.evaluate(axe);
      const found = await page.evaluate(() => window.axe.run({ runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa'] })
        .then((r) => r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target).slice(0, 3).join(' | ')}`)));
      check(`${name}: acessível no tema ${theme}`, found.length === 0, found.join('; '));
      for (const scale of [1, 1.5, 2]) {
        await cdp.send('Emulation.setDeviceMetricsOverride', { width: Math.round(1360 / scale), height: Math.round(840 / scale), deviceScaleFactor: scale, mobile: false });
        const cut = await page.evaluate(() => [...document.querySelectorAll('main, main *')].filter((e) => e.scrollWidth > e.clientWidth + 1
          && getComputedStyle(e).overflowX !== 'visible' && !e.matches('input, .sr-only')).map((e) => e.className || e.tagName));
        check(`${name}: nada cortado, ${theme} a ${scale * 100}%`, cut.length === 0, cut.join(', '));
        if (shots) await page.screenshot({ path: join(shots, `${name}-${theme}-${scale * 100}.png`) });
      }
    }
    await cdp.send('Emulation.clearDeviceMetricsOverride');
    await page.evaluate(() => { document.documentElement.dataset.theme = 'dark'; });
  }
  async function fillTarget(name, file) {
    await page.getByLabel('Nome do caso').fill(name);
    await page.getByLabel('Arquivo do pacote').fill(join(work, file));
  }

  console.log('== Início e formulário');
  await title('O que aconteceu neste computador?').waitFor();
  await inspect('inicio');
  await button('Nova coleta').click();
  await button('Desmarcar todas').click();
  await button('Continuar').click();
  check('sem evidência não avança', await page.getByText('Escolha ao menos uma evidência.').isVisible());
  await button('Marcar todas').click();
  await inspect('evidencias');
  await button('Continuar').click();
  await button('Continuar').click();
  check('sem senha não avança', await page.getByText('Defina uma senha para o pacote.').isVisible());
  check('o foco vai para o campo com erro', await page.evaluate(() => document.activeElement.id) === 'password');
  await page.keyboard.type('girafa lenta "come" telha');
  await page.keyboard.press('Enter');
  check('senhas diferentes não avançam', await page.getByText('As duas senhas estão diferentes.').isVisible());
  await page.keyboard.type('girafa lenta "come" telha');
  await inspect('protecao');
  await page.keyboard.press('Enter');
  await title('Onde gravar').waitFor();
  await fillTarget(names[0], 'completo.fpkg');
  await inspect('destino');

  console.log('== Coleta completa');
  await button('Iniciar coleta').click();
  await title('Coletando evidências').waitFor();
  const line = await powershell(`for ($i = 0; $i -lt 40 -and -not $line; $i++) { Start-Sleep -Milliseconds 250; $line = (Get-CimInstance Win32_Process -Filter "ParentProcessId=${app.pid} AND Name='ForensicCollector.exe'").CommandLine }; $line`);
  check('a linha de comando do coletor não mostra a senha', line.includes('completo.fpkg') && !line.includes('girafa'), line || 'coletor não encontrado');
  if (shots) await page.screenshot({ path: join(shots, 'coletando.png') });
  await title(/^Pacote gravado/).waitFor({ timeout: 240_000 });
  await inspect('resultado');
  const collected = await page.locator('.progress [data-state=done]').count();
  check('os 8 itens foram coletados', collected === 8, `${collected}`);
  check('o pacote existe e não há restos', statSync(join(work, 'completo.fpkg')).size > 10_000 && readdirSync(work).length === 1, readdirSync(work).join());
  check('o pacote é do formato v2 e a senha não está nele', !readFileSync(join(work, 'completo.fpkg')).includes('girafa'));
  await button('Voltar ao início').click();
  await page.getByText(names[0], { exact: true }).waitFor();
  await inspect('recentes');

  console.log('== Recusas e cancelamento');
  async function toTarget() {
    await button('Nova coleta').click();
    await button('Continuar').click();
    check('a senha anterior não fica no formulário', await page.getByLabel('Senha do pacote').inputValue() === '');
  }
  await toTarget();
  await page.getByText('Sem proteção', { exact: true }).click();
  await page.getByText('Assinar com um certificado digital').click();
  await page.getByLabel('Certificado', { exact: true }).fill(join(work, 'nao-existe.pfx'));
  await button('Continuar').click();
  await fillTarget(names[2], 'completo.fpkg');
  const before = statSync(join(work, 'completo.fpkg')).mtimeMs;
  await button('Iniciar coleta').click();
  await title('A coleta não começou').waitFor();
  check('evidência existente não é substituída', await page.getByText('Já existe um arquivo em').isVisible() && statSync(join(work, 'completo.fpkg')).mtimeMs === before);
  await inspect('falha');
  await button('Ajustar e tentar de novo').click();
  await button(/Destino/).click();
  await fillTarget(names[2], 'certificado.fpkg');
  await button('Iniciar coleta').click();
  await title('A coleta não começou').waitFor();
  check('certificado inexistente explica o erro', (await page.getByRole('alert').textContent()).includes('nao-existe.pfx'), await page.getByRole('alert').textContent());

  console.log('== Pacote assinado');
  const fingerprint = await powershell(`$r = [Security.Cryptography.RSA]::Create(2048)
    $q = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Perito E2E', $r, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $c = $q.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
    [IO.File]::WriteAllBytes('${join(work, 'perito.pfx')}', $c.Export('Pfx', 'p w"1'))
    [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-', '')`);
  await button('Ajustar e tentar de novo').click();
  await button('Desmarcar todas').click();
  await page.getByText('Itens de inicialização').click();
  await button(/Proteção/).click();
  await page.getByLabel('Certificado', { exact: true }).fill(join(work, 'perito.pfx'));
  await page.getByLabel('Senha do certificado').fill('p w"1');
  await button(/Destino/).click();
  await button('Iniciar coleta').click();
  await title('Pacote gravado').waitFor({ timeout: 60_000 });
  check('assinado com o certificado escolhido', fingerprint.length === 64 && await page.getByText(fingerprint).isVisible() && await page.getByText('CN=Perito E2E').isVisible(),
    `esperado ${fingerprint || '(vazio)'}, na tela ${await page.locator('.result code').allTextContents()}`);
  check('só o item marcado foi coletado', await page.locator('.progress [data-state=done]').count() === 1 && await page.locator('.progress [data-state=skipped]').count() === 7);
  await inspect('assinado');
  rmSync(join(work, 'perito.pfx'));
  rmSync(join(work, 'certificado.fpkg'));
  await button('Voltar ao início').click();
  await button(`Tirar ${names[2]} da lista`).click();

  await toTarget();
  await page.getByText('Sem proteção', { exact: true }).click();
  await button('Continuar').click();
  await fillTarget(names[1], 'cancelado.fpkg');
  await button('Iniciar coleta').click();
  await page.locator('.progress [data-state=running]').first().waitFor();
  await button('Cancelar coleta').click();
  await title('Coleta cancelada').waitFor();
  check('cancelar não deixa arquivos', readdirSync(work).join() === 'completo.fpkg', readdirSync(work).join());
  await button('Voltar ao início').click();

  console.log('== Casos recentes');
  await page.getByText(names[0], { exact: true }).first().waitFor();
  check('só o caso gravado entrou na lista', await page.getByText(names[0], { exact: true }).count() === 1 && await page.getByText(names[1]).count() === 0);
  rmSync(join(work, 'completo.fpkg'));
  await page.reload();
  await page.getByText('O arquivo não está mais neste caminho').first().waitFor();
  await button(`Tirar ${names[0]} da lista`).click();
  await page.getByText(names[0], { exact: true }).waitFor({ state: 'detached' });
  check('nenhum erro no console nem bloqueio da CSP', problems.length === 0, problems.join(' | '));
  await button('Fechar').click();
  await Promise.race([exited, new Promise((r) => setTimeout(r, 5000))]);
  check('o botão Fechar encerra o aplicativo', app.exitCode === 0, `${app.exitCode}`);
} catch (error) {
  check('o teste chegou ao fim', false, error.message);
} finally {
  await browser?.close().catch(() => {});
  if (app.exitCode === null) app.kill();
  if (existsSync(work)) rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
}
if (failures) { console.error(`${failures} verificações falharam.`); process.exit(1); }
console.log('Tudo certo.');
