// Abre o aplicativo de verdade e controla a janela pelo WebView2. Os arquivos ficam em uma pasta temporária, apagada no fim.
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { chromium } from 'playwright-core';

const exe = resolve(process.argv[2] ?? '../../target/release/dfir-forensics-toolkit.exe');
export const shots = process.argv[3] && resolve(process.argv[3]);
const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');
let failures = 0;
export const check = (name, ok, extra = '') => { console.log(`${ok ? 'ok   ' : 'FALHA'} ${name}${ok ? '' : ` ${extra}`}`); if (!ok) failures++; };
export const powershell = (command) => new Promise((done) => {
  const ps = spawn('powershell.exe', ['-NoProfile', '-Command', command]);
  let out = ''; ps.stdout.on('data', (d) => { out += d; }); ps.once('close', () => done(out.trim()));
});

export async function withApp(scenario) {
  if (shots) mkdirSync(shots, { recursive: true });
  const work = mkdtempSync(join(tmpdir(), 'dfir-app-'));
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
    await scenario({ page, app, work, button: (name) => page.getByRole('button', { name }), title: (name) => page.getByRole('heading', { name, exact: true }), inspect: (name) => inspect(page, name) });
    check('nenhum erro no console nem bloqueio da CSP', problems.length === 0, problems.join(' | '));
    await page.getByRole('button', { name: 'Fechar' }).click();
    await Promise.race([exited, new Promise((r) => setTimeout(r, 5000))]);
    check('o botão Fechar encerra o aplicativo', app.exitCode === 0, `${app.exitCode}`);
  } catch (error) {
    check('o teste chegou ao fim', false, error.message);
  } finally {
    await browser?.close().catch(() => {});
    if (app.exitCode === null) app.kill();
    rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
  }
  if (failures) { console.error(`${failures} verificações falharam.`); process.exit(1); }
  console.log('Tudo certo.');
}

/** Acessibilidade nos dois temas; conteúdo cortado e capturas em 100%, 150% e 200% de escala. */
async function inspect(page, name) {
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
        && getComputedStyle(e).overflowX !== 'visible' && getComputedStyle(e).textOverflow !== 'ellipsis' && !e.matches('input, .sr-only, .table')).map((e) => e.className || e.tagName));
      check(`${name}: nada cortado, ${theme} a ${scale * 100}%`, cut.length === 0, cut.join(', '));
      if (shots) await page.screenshot({ path: join(shots, `${name}-${theme}-${scale * 100}.png`) });
    }
  }
  await cdp.send('Emulation.clearDeviceMetricsOverride');
  await page.evaluate(() => { document.documentElement.dataset.theme = 'dark'; });
}
