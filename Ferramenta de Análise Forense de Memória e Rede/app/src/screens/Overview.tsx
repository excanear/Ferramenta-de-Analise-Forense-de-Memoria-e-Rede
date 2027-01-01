import { CaretRight, LinkBreak } from '@phosphor-icons/react';
import { bySeverity, repeatedFiles, riskOf, severityLabel, tacticLabel, type Analysis, type Finding } from '../analysis';
import { CopyButton, SeverityMark } from '../parts';

const fileName = (path: string) => path.slice(path.lastIndexOf('\\') + 1);
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export function Overview({ data, onFinding }: { data: Analysis; onFinding: (f: Finding) => void }) {
  const { findings, evidence: ev, package: pack } = data;
  const risk = riskOf(data.risk);
  const [repeated] = repeatedFiles(findings);
  const first = [...findings].sort(bySeverity).slice(0, 3);
  const tactics = [...new Set(findings.map((f) => f.attackTactic))]
    .map((t) => ({ tactic: t, items: findings.filter((f) => f.attackTactic === t).sort(bySeverity) }))
    .sort((a, b) => b.items.length - a.items.length);

  return (
    <div className="overview">
      <section className="lead">
        <p className="risk" data-severity={risk.severity}><SeverityMark value={risk.severity} />{risk.label}</p>
        {repeated ? (
          <>
            <h1>{fileName(repeated[0])} aparece em {repeated[1].length} dos {findings.length} achados</h1>
            <p>O mesmo arquivo em vários pontos do sistema é o melhor lugar para começar.</p>
            <div className="path"><code>{repeated[0]}</code><CopyButton text={repeated[0]} label="Copiar caminho" /></div>
          </>
        ) : (
          <>
            <h1>{findings.length ? `${plural(findings.length, 'achado', 'achados')}, sem um arquivo em comum` : 'Nenhum achado neste pacote'}</h1>
            <p>{findings.length ? 'Nenhum arquivo se repete entre os achados. Avalie cada um por conta própria.' : 'As heurísticas não apontaram nada. Isso não prova que o computador está limpo: veja também o que faltou coletar.'}</p>
          </>
        )}
      </section>

      <div className="columns">
        <div>
          {first.length > 0 && <section>
            <h2>Comece por aqui</h2>
            <ul className="first">
              {first.map((f) => (
                <li key={f.id}>
                  <button onClick={() => onFinding(f)}>
                    <SeverityMark value={f.severity} />
                    <span><strong>{f.summary}</strong><code>{f.detail}</code></span>
                    <CaretRight size={18} />
                  </button>
                </li>
              ))}
            </ul>
          </section>}

          {tactics.length > 0 && <section>
            <h2>Achados por tática de ataque</h2>
            <p className="hint">Cada marca é um achado. Selecione uma para abrir.</p>
            <ul className="tactics">
              {tactics.map(({ tactic, items }) => (
                <li key={tactic}>
                  <span>{tacticLabel(tactic)}</span>
                  <span className="marks">
                    {items.map((f) => (
                      <button key={f.id} onClick={() => onFinding(f)} title={f.summary} aria-label={`${f.summary}, severidade ${severityLabel[f.severity].toLowerCase()}`}>
                        <SeverityMark value={f.severity} />
                      </button>
                    ))}
                  </span>
                  <span className="count">{items.length}</span>
                </li>
              ))}
            </ul>
          </section>}
        </div>

        <aside>
          <section>
            <h2>Integridade do pacote</h2>
            {pack.signature === 'INVALID' && (
              <p className="broken-note"><LinkBreak size={20} />O pacote mudou depois de assinado, ou a assinatura é de outro arquivo. Peça uma nova cópia a quem coletou.</p>
            )}
            <dl>
              <dt>Conteúdo</dt>
              <dd>{{ ENCRYPTED: 'Criptografado e íntegro', HMAC: 'Aberto, com HMAC íntegro', NONE: 'Aberto e sem proteção: uma alteração não seria percebida' }[pack.protection]}</dd>
              <dt>Assinatura</dt>
              <dd>{pack.signature === 'VALID' ? pack.signer : pack.signature === 'INVALID' ? 'Inválida' : 'O pacote não foi assinado'}</dd>
              {pack.fingerprint && (
                <>
                  <dt>SHA-256 do certificado</dt>
                  <dd><code>{pack.fingerprint}</code><CopyButton text={pack.fingerprint} label="Copiar impressão digital" /></dd>
                </>
              )}
            </dl>
          </section>
          <section>
            <h2>O que foi coletado</h2>
            <dl>
              <dt>Processos</dt><dd>{ev.Processes.length.toLocaleString('pt-BR')}</dd>
              <dt>Conexões</dt><dd>{ev.Connections.length.toLocaleString('pt-BR')}</dd>
              <dt>Computador</dt><dd>{ev.SystemInfo.Hostname}</dd>
              <dt>Usuário</dt><dd>{ev.SystemInfo.Username}</dd>
              <dt>Sistema</dt><dd>{ev.SystemInfo.OsVersion}</dd>
              <dt>Administrador</dt><dd>{ev.SystemInfo.IsElevated ? 'Sim' : 'Não'}</dd>
            </dl>
            {ev.Limitations.length > 0 && (
              <>
                <h3>O que faltou</h3>
                <ul className="limits">{ev.Limitations.map((l) => <li key={l}>{l}</li>)}</ul>
              </>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}
