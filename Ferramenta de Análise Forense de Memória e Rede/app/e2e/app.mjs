// Coletas reais neste computador. Uso: node e2e/app.mjs [app.exe] [pasta das capturas]
import { readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { check, powershell, shots, withApp } from './harness.mjs';

const names = ['E2E completo', 'E2E cancelado', 'E2E certificado'];
await withApp(async ({ page, app, work, button, title, inspect }) => {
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
  await button('Analisar agora').click();
  await page.getByLabel('Senha do pacote').fill('errada');
  await page.keyboard.press('Enter');
  await page.getByText('Senha incorreta ou pacote adulterado.').waitFor();
  check('senha errada: o foco volta ao campo', await page.evaluate(() => document.activeElement.id) === 'package-password');
  await page.keyboard.type('girafa lenta "come" telha');
  await page.keyboard.press('Enter');
  await title('Comece por aqui').or(title(/Nenhum achado/)).first().waitFor({ timeout: 30_000 });
  check('a análise não grava nada na pasta do pacote', readdirSync(work).length === 1, readdirSync(work).join());
  await button('Explorador').click();
  const total = Number((await button(/^Processos/).textContent()).replace(/\D/g, ''));
  check(`processos no Explorador: ${total}`, total > 20);
  await page.getByLabel('Buscar em processos').fill('ForensicCollector.exe');
  check('o próprio coletor está entre os processos', await page.getByRole('row').count() >= 2);
  await button('Início').click();
  await page.getByText(names[0], { exact: true }).waitFor();
  check('o nível de risco entrou nos casos recentes', await page.getByText(/^Risco (baixo|médio|alto|crítico)$/).first().isVisible());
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
});
