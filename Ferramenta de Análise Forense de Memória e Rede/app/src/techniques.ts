/** O que a tela explica sobre cada técnica que as heurísticas apontam. */
interface Technique { name: string; why: string; check: string[] }

const techniques: Record<string, Technique> = {
  T1014: {
    name: 'Rootkit',
    why: 'O processo existe no kernel, mas não aparece na lista do Windows. Pode ser um rootkit, ou um processo que terminou durante a coleta.',
    check: ['Repita a coleta e veja se ele continua ausente.', 'Capture a memória RAM antes de desligar o computador.'],
  },
  'T1546.012': {
    name: 'Injeção por IFEO',
    why: 'Quando alguém abre o programa citado, o Windows executa outro no lugar. Em programas como o sethc.exe, isso dá acesso sem senha.',
    check: ['Veja qual programa é aberto no lugar do original.', 'Confira se um depurador foi instalado de propósito.'],
  },
  'T1546.010': {
    name: 'AppInit_DLLs',
    why: 'As DLLs citadas são carregadas em todo programa com janela. Quase nenhum programa atual precisa disso.',
    check: ['Verifique a assinatura e a origem de cada DLL.', 'Veja se algum produto de segurança antigo a instalou.'],
  },
  T1571: {
    name: 'Porta não padrão',
    why: 'Programas de controle remoto costumam usar portas fora do 80 e 443 para escapar de filtros de rede.',
    check: ['Veja a quem pertence o IP de destino.', 'Confira se o programa deveria acessar a internet.', 'Procure o mesmo destino nos registros do firewall.'],
  },
  T1071: {
    name: 'Protocolo de aplicação',
    why: 'Muitas conexões para o mesmo servidor podem ser um programa malicioso falando com quem o controla. Navegadores também fazem isso.',
    check: ['Identifique o programa que abriu as conexões.', 'Compare com o tráfego normal deste computador.'],
  },
  'T1546.003': {
    name: 'Assinatura de eventos WMI',
    why: 'Uma assinatura WMI executa um comando quando algo acontece no Windows, sem aparecer nas listas comuns de inicialização. Poucos programas legítimos fazem isso.',
    check: ['Leia o comando e o filtro que o dispara.', 'Colete o arquivo citado antes de remover a assinatura.'],
  },
  'T1543.003': {
    name: 'Serviço do Windows',
    why: 'Serviços automáticos iniciam antes do login e com muitos privilégios. Em pasta de usuário, qualquer programa pode trocar o arquivo.',
    check: ['Confira quando o serviço foi criado, no evento 7045.', 'Verifique a assinatura e o hash do executável.'],
  },
  'T1547.001': {
    name: 'Chaves Run e pasta de inicialização',
    why: 'O programa abre a cada login. É o método de persistência mais comum, e também o de muitos aplicativos legítimos.',
    check: ['Veja se o programa é conhecido e assinado.', 'Confira a data de criação do arquivo.'],
  },
  'T1053.005': {
    name: 'Tarefa agendada',
    why: 'Uma tarefa que roda de uma pasta de usuário pode reinstalar um programa depois que ele é removido.',
    check: ['Veja quem criou a tarefa, no evento 4698.', 'Abra o arquivo que ela executa.'],
  },
  'T1059.001': {
    name: 'PowerShell',
    why: 'Comandos codificados ou em janela oculta escondem o que está sendo executado.',
    check: ['Leia o comando inteiro; se estiver codificado, decodifique.', 'Procure o processo que o iniciou.', 'Leia o evento 4104, se o registro de scripts estiver ativo.'],
  },
  'T1036.001': {
    name: 'Assinatura de código inválida',
    why: 'O arquivo foi assinado, mas mudou depois disso ou o certificado não é confiável.',
    check: ['Compare o hash com o do fabricante.', 'Veja quem é o titular do certificado.'],
  },
  '': {
    name: '',
    why: 'Sem assinatura, não dá para saber quem fez o programa. Sozinho, isso não indica ataque.',
    check: ['Pesquise o hash SHA-256.', 'Veja se outros achados citam o mesmo arquivo.'],
  },
};

export const techniqueOf = (id: string): Technique => techniques[id] ?? techniques[''];
