<div align="center">

# DFIR Forensics Toolkit
### Ferramenta de Análise Forense de Memória e Rede

[![.NET](https://img.shields.io/badge/.NET-8.0-512BD4?logo=dotnet)](https://dotnet.microsoft.com/)
[![Java](https://img.shields.io/badge/Java-17-ED8B00?logo=openjdk)](https://openjdk.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Windows](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows)](https://www.microsoft.com/windows)

**Coleta evidências de processos, rede e persistência em computadores Windows mostra por onde começar a investigar e gera o laudo em PDF**

[Recursos](#-recursos-principais) • [Instalação](#-instalação-rápida) • [Uso](#-uso) • [Documentação](#-documentação) • [Contribuir](#-contribuindo)

![Painel de um caso fictício, com o nível de risco e por onde começar](docs/painel.png)

</div>

---

## 📖 Sobre o Projeto

O **DFIR Forensics Toolkit** é um aplicativo para Windows que coleta evidências, analisa e gera o laudo. Por dentro, ele usa dois programas que também funcionam sozinhos, pela linha de comando: um **coletor em C#**, que grava as evidências de um computador em um pacote protegido, e um **analisador em Java**, que lê o pacote e aplica as heurísticas.

> **O que a ferramenta não faz:** ela não captura nem analisa o conteúdo da memória RAM. De "memória", ela registra os processos em execução no momento da coleta. Para um dump de RAM, use ferramentas como WinPmem e Volatility.

### 🎯 Casos de Uso

- ✅ **Resposta a Incidentes**: Coleta rápida de evidências voláteis durante investigações
- ✅ **Threat Hunting**: Identificação proativa de indicadores de comprometimento (IOCs)
- ✅ **Análise de Malware**: Detecção de persistência e comportamentos suspeitos
- ✅ **Compliance e Auditoria**: Documentação técnica detalhada em formato PDF
- ✅ **Investigações Corporativas**: Análise de processos, conexões e configurações do sistema

---

## ⚡ Recursos Principais

### 🪟 Aplicativo

- **Coleta** em três passos, com o andamento de cada item ao vivo e a opção de cancelar
- **Painel:** nível de risco, integridade do pacote, o que faltou coletar e por onde começar
- **Achados:** busca, filtros, evidência, quem iniciou o processo, por que importa e o que verificar
- **Explorador:** árvore de processos, conexões e tudo o que inicia sozinho, com busca e ordenação
- **Laudo:** PDF, JSON e CSV, com o SHA-256 de cada arquivo
- Tema claro e escuro, uso só pelo teclado, e nenhum Java para instalar

| Achados | Explorador |
|---|---|
| ![Lista de achados com o detalhe de um PowerShell oculto](docs/achados.png) | ![Árvore de processos com o detalhe do processo escolhido](docs/explorador.png) |

![Capa, resumo e achados do laudo em PDF](docs/laudo-pdf.png)

### 🖥️ Coletor (C#)

- Processos: caminho, linha de comando, processo pai, SHA-256 e assinatura, inclusive a dos arquivos do Windows, que fica em catálogos
- Busca por processos que existem no kernel mas não aparecem na lista do sistema
- Conexões TCP e UDP, IPv4 e IPv6
- Persistência: chaves Run (64 e 32 bits), serviços, tarefas agendadas, WMI, pastas de inicialização, IFEO e AppInit_DLLs
- Pacote com criptografia AES-256-GCM, ou aberto com HMAC-SHA256, e assinatura digital CMS opcional
- O que não pôde ser lido fica registrado no pacote e aparece no relatório

### 📊 Analisador (Java)

- Laudo em PDF com todas as evidências coletadas, os achados e o mapeamento MITRE ATT&CK
- DNS reverso, país, ASN e organização dos IPs externos
- Verificação da integridade e da assinatura do pacote
- Exportação dos achados em JSON e CSV
- Modo offline (`--no-network`)

---

## 🚀 Instalação Rápida

### Versão pronta

Na página de [versões](https://github.com/excanear/Ferramenta-de-Analise-Forense-de-Memoria-e-Rede/releases), a partir da 2.0, há dois arquivos. Nenhum deles precisa de .NET ou Java instalado:

| Arquivo | Para quê |
|---|---|
| `DFIR-Forensics-Toolkit-<versão>-setup.exe` | Instala no computador de quem analisa |
| `DFIR-Forensics-Toolkit-win-x64.zip` | Roda sem instalar: extraia tudo e abra `dfir-forensics-toolkit.exe` |

Para coletar em outro computador, leve só o `ForensicCollector.exe`, que está no `.zip`, em um pendrive. Os programas não têm assinatura digital, então o Windows pode mostrar um aviso na primeira vez.

O aplicativo usa o WebView2, que já vem no Windows 11 e na maioria dos Windows 10; o instalador o baixa se faltar.

### Compilação

| Componente | Versão | Uso |
|-----------|---------|-----|
| **Windows** | 10/11 (64-bit) | Sistema operacional |
| **.NET SDK** | 8.0+ | Coletor |
| **Java JDK** | 17+ | Analisador |
| **Maven** | 3.6+ | Build do Java |
| **Node.js** | 24+ | Interface do aplicativo |
| **Rust** | estável | Aplicativo, com as ferramentas de C++ do Visual Studio |

```powershell
winget install Microsoft.DotNet.SDK.8 EclipseAdoptium.Temurin.17.JDK OpenJS.NodeJS Rustlang.Rustup
git clone https://github.com/excanear/Ferramenta-de-Analise-Forense-de-Memoria-e-Rede.git
cd "Ferramenta-de-Analise-Forense-de-Memoria-e-Rede\Ferramenta de Análise Forense de Memória e Rede"
```

O Maven não está no winget: baixe em [maven.apache.org](https://maven.apache.org/download.cgi) e coloque a pasta `bin` dele no `PATH`. As ferramentas de C++ vêm com o [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/), na opção "Desenvolvimento para desktop com C++". Os comandos abaixo partem da pasta do projeto.

#### 1️⃣ Aplicativo completo
```powershell
cd app
npm ci
npm run resources   # Compila o coletor e o analisador e prepara o Java que vão dentro do aplicativo
npm run app:build
```
📦 Aplicativo: `target\release\dfir-forensics-toolkit.exe`, na raiz do repositório; o instalador fica em `target\release\bundle\nsis`. Durante o desenvolvimento, use `npm run app`.

#### 2️⃣ Só o coletor (C#)
```powershell
cd collector-cs
dotnet build -c Release
```
📦 Executável gerado: `collector-cs\bin\Release\net8.0-windows\ForensicCollector.exe`. Ele precisa do .NET 8; para um arquivo único, que roda em qualquer Windows 10 ou 11 de 64 bits:

```powershell
dotnet publish -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true `
  -p:DebugType=none `
  -p:IncludeNativeLibrariesForSelfExtract=true
```
📦 Executável único: `collector-cs\bin\Release\net8.0-windows\win-x64\publish\ForensicCollector.exe`

#### 3️⃣ Só o analisador (Java)
```powershell
cd analyzer-java
mvn clean package
```
📦 JAR gerado: `analyzer-java\target\analyzer.jar`

---

## 💡 Uso

**Execute como administrador** para uma coleta completa. Sem isso a ferramenta funciona, mas não lê o caminho, o hash e a assinatura dos processos do sistema, e o relatório avisa o que faltou.

### 🪟 Aplicativo

1. **Nova coleta:** escolha as evidências, a proteção e onde gravar. Ou use **Abrir pacote** para analisar um que veio de outro computador.
2. **Analisar agora:** digite a senha do pacote. O Painel mostra por onde começar.
3. **Laudo:** escolha os formatos e exporte.

A análise acontece na memória: a evidência decifrada só vai para o disco se você exportar o laudo, que não tem senha. A consulta de país e dono dos IPs vem desligada.

![Tela Laudo, com os formatos e o destino](docs/laudo.png)

### ⌨️ Linha de Comando

O `ForensicCollector.exe` e o `analyzer.jar` estão no `.zip` da versão. Sem Java instalado, troque `java` por `.\runtime\bin\java.exe`, que vem junto.

#### Coleta de Evidências
```powershell
# Pacote criptografado
.\ForensicCollector.exe C:\Evidencias\caso001.fpkg "SenhaForte@123"

# Pacote aberto, com HMAC para detectar alterações
.\ForensicCollector.exe C:\Evidencias\caso001.fpkg "SenhaForte@123" --no-encrypt --hmac

# Pacote criptografado e assinado
.\ForensicCollector.exe C:\Evidencias\caso001.fpkg "SenhaForte@123" `
  --sign --pfx C:\Certs\forensic.pfx --pfx-pass "PfxPassword"
```

| Opção | Efeito |
|---|---|
| `--no-encrypt` | Não criptografa o pacote |
| `--hmac` | Com `--no-encrypt`, protege a integridade com HMAC-SHA256 |
| `--sign` | Assina o pacote; exige `--pfx` |
| `--pfx <arquivo>` / `--pfx-pass <senha>` | Certificado PFX com a chave privada, e a senha dele |
| `--only <itens>` | Coleta só estes itens, separados por vírgula: `processes`, `connections`, `registry`, `tasks`, `wmi`, `startup`, `ifeo`, `appinit` |
| `--progress-json` | Informa o andamento em JSON, um objeto por linha, para uso por outros programas |
| `--json` | Grava também um `.json` **sem criptografia** ao lado do pacote |
| `--log <arquivo>` / `--log-level <off\|warn\|info>` | Log de erros; o padrão é `%TEMP%\ForensicCollector-errors.log` |

#### Análise e Geração de Relatório
```powershell
# Com DNS reverso, país e ASN
java -jar analyzer.jar C:\Evidencias\caso001.fpkg "SenhaForte@123" C:\Relatorios\relatorio.pdf

# Offline, exportando os achados
java -jar analyzer.jar C:\Evidencias\caso001.fpkg "SenhaForte@123" C:\Relatorios\relatorio.pdf `
  --no-network --ioc-json C:\IOCs\iocs.json --ioc-csv C:\IOCs\iocs.csv
```

Com `--json`, a análise completa sai na saída padrão, para uso por outros programas, e nada é gravado em disco:

```powershell
java -jar analyzer.jar --json C:\Evidencias\caso001.fpkg - --no-network
```

Com `--export`, essa análise vira arquivos, sem pedir a senha de novo. Use o `cmd`, porque o PowerShell 5.1 altera os acentos entre um programa e outro:

```bat
java -jar analyzer.jar --json caso001.fpkg - --no-network | java -jar analyzer.jar --export --pdf laudo.pdf --ioc-csv achados.csv
```

Sem `--no-network`, os IPs externos do pacote são enviados ao seu servidor DNS e ao `whois.cymru.com`. Em uma investigação sigilosa, use o modo offline.

**Senha fora da linha de comando:** uma senha digitada no comando fica no histórico do terminal. Nos dois programas, use `-` no lugar dela e defina a variável de ambiente `FPKG_PASSWORD`. No coletor, a senha do certificado também aceita `-`, com a variável `FPKG_PFX_PASSWORD`.

**Códigos de saída**, nos dois programas: `0` sucesso, `1` uso incorreto, `2` falha. Um pacote com assinatura inválida ainda gera o relatório, com o aviso em destaque.

---

## 📋 Heurísticas de Detecção

Um achado é um ponto a investigar, não a prova de um ataque: programas legítimos também se instalam em AppData, por exemplo.

| Heurística | Severidade | MITRE ATT&CK |
|---|---|---|
| Processo ausente da lista do sistema | 🔴 Alta | T1014 |
| Processo sem janela, sem assinatura válida, conectado a um IP externo fora das portas 80 e 443 | 🔴 Alta | T1571 |
| Serviço automático em pasta de usuário ou temporária | 🔴 Alta | T1543.003 |
| Assinatura WMI que executa comando ou script | 🔴 Alta | T1546.003 |
| IFEO com Debugger | 🔴 Alta | T1546.012 |
| AppInit_DLLs habilitado | 🔴 Alta em pasta de usuário, 🟡 Média nas demais | T1546.010 |
| Outra conexão externa fora das portas 80 e 443 | 🟡 Média | T1571 |
| Chave Run ou arquivo de inicialização em pasta de usuário | 🟡 Média | T1547.001 |
| Tarefa agendada que usa pasta de usuário | 🟡 Média | T1053.005 |
| PowerShell codificado, oculto ou baixando conteúdo | 🟡 Média | T1059.001 |
| Binário com assinatura inválida | 🟡 Média | T1036.001 |
| Cinco ou mais conexões para o mesmo destino | 🟡 Média, 🟢 Baixa nas portas 80 e 443 | T1071 |
| Binário não assinado | 🟢 Baixa | - |
| Atalho de inicialização; script em chave Run ou tarefa; PowerShell em execução | 🟢 Baixa | T1547.001, T1053.005, T1059.001 |

A busca por processos ocultos encontra rootkits que filtram a lista de processos. Um rootkit de kernel pode enganar também essa busca.

---

## 🔒 Segurança e Integridade

- **Criptografia:** AES-256-GCM. Senha errada ou qualquer byte alterado faz a análise recusar o pacote.
- **Chave:** PBKDF2-HMAC-SHA256 com 100.000 iterações, salt de 128 bits e nonce de 96 bits aleatórios por pacote.
- **HMAC:** nos pacotes abertos, detecta alterações feitas por quem não tem a senha.
- **Assinatura CMS:** mostra que o pacote não mudou desde que foi assinado. O relatório traz o titular e a impressão digital do certificado. A cadeia não é validada, então confirme a impressão digital com quem assinou.
- **Sem HMAC, criptografia ou assinatura**, o relatório avisa que alterações não seriam percebidas.
- **No computador analisado**, o coletor só lê. Ele grava o pacote, o log e, se pedido, o JSON. Rodar qualquer programa também deixa rastros no Windows; grave a saída em um disco externo.

Pacotes do coletor 1.0 ainda podem ser analisados, mas os processos ocultos e as assinaturas de binários são ignorados, porque aquela versão os registrava errado.

---

## 📚 Documentação

### Estrutura do Projeto
```
Ferramenta de Análise Forense de Memória e Rede/
├── app/                       # Aplicativo (Tauri)
│   ├── src/                  # Interface em React e TypeScript
│   ├── src-tauri/            # Janela, arquivos e chamada dos dois programas, em Rust
│   └── e2e/                  # Teste do aplicativo de verdade
├── collector-cs/              # Coletor C#, linha de comando
│   ├── src/
│   │   ├── Collectors/       # Módulos de coleta
│   │   ├── Models/           # Modelos de dados
│   │   └── Security/         # Criptografia/Assinatura
│   └── ForensicCollector.csproj
├── analyzer-java/             # Analisador Java
│   ├── src/main/java/com/dfir/analyzer/
│   │   ├── EvidenceAnalyzer.java
│   │   ├── PdfReportGenerator.java
│   │   └── ...
│   └── pom.xml
└── scripts/                   # Scripts auxiliares
    ├── sign-exe.ps1          # Assinatura Authenticode do executável
    ├── app-resources.ps1     # Prepara o que vai dentro do aplicativo
    ├── package.ps1           # Junta o instalador e o .zip da versão
    └── test-e2e.ps1          # Teste de ponta a ponta
```

### Formato do Pacote Forense (versão 2)

| Campo | Bytes | Conteúdo |
|---|---|---|
| Identificação | 4 | `FPKG` |
| Versão | 1 | `2` |
| Proteção | 1 | `0` nenhuma, `1` AES-256-GCM, `2` HMAC-SHA256 |
| Salt | 16 | Para o PBKDF2 |
| Nonce | 12 | Para o AES-GCM |
| Tamanho | 4 | Tamanho do conteúdo, em little-endian |
| Conteúdo | variável | JSON cifrado e tag GCM de 16 bytes, ou JSON e HMAC de 32 bytes, ou só o JSON |
| Assinatura, opcional | 4 + variável | Tamanho e CMS destacada sobre tudo o que vem antes |

O cabeçalho também é autenticado pelo GCM e pelo HMAC.

### Testes

```powershell
# Depois de compilar; coleta neste computador em uma pasta temporária, apagada no fim
powershell -ExecutionPolicy Bypass -File scripts\test-e2e.ps1
```

```powershell
# Aplicativo, na pasta app
npm test                # Regras da interface
npm run test:app        # Abre o aplicativo e faz coletas reais em uma pasta temporária
npm run test:case       # Painel, Achados, Explorador e Laudo com um pacote sintético de dez mil processos
```

Os testes do analisador rodam junto com `mvn clean package`. O GitHub Actions executa tudo a cada mudança.

---

## 🤝 Contribuindo

Contribuições são bem-vindas! Para contribuir:

1. 🍴 Fork o projeto
2. 🌿 Crie uma branch para sua feature (`git checkout -b feature/MinhaFeature`)
3. 💾 Commit suas mudanças (`git commit -m 'Adiciona MinhaFeature'`)
4. 📤 Push para a branch (`git push origin feature/MinhaFeature`)
5. 🔃 Abra um Pull Request

### Diretrizes de Contribuição
- ✅ Código deve seguir as convenções de estilo do projeto
- ✅ Adicione testes para novas funcionalidades
- ✅ Atualize a documentação conforme necessário
- ✅ Mantenha commits atômicos e bem descritos

---

## 📄 Licença

Este projeto está licenciado sob a **Licença MIT** - veja o arquivo [LICENSE](LICENSE) para detalhes. As fontes IBM Plex, usadas no aplicativo e no PDF, seguem a SIL Open Font License 1.1.

---

## 👨‍💻 Autor

<div align="center">

### **Escanearcpl**

[![GitHub](https://img.shields.io/badge/GitHub-@Escanearcpl-181717?logo=github)](https://github.com/excanear)
[![Portfolio](https://img.shields.io/badge/Portfolio-Escanearcpl-4285F4?logo=google-chrome)](https://github.com/excanear)

**Desenvolvido com ❤️ para a comunidade de segurança cibernética**

</div>

---

## ⚠️ Aviso Legal

Esta ferramenta é destinada **exclusivamente para uso legítimo** em:
- ✅ Investigações forenses autorizadas
- ✅ Resposta a incidentes de segurança
- ✅ Pesquisa e educação em segurança cibernética
- ✅ Auditorias e testes de conformidade

**⚠️ O uso indevido desta ferramenta pode violar leis locais e internacionais. O autor não se responsabiliza por uso inadequado ou ilegal.**

---

## 📞 Suporte

- 📧 **Contato**: Entre em contato via GitHub

---

<div align="center">

### ⭐ Se este projeto foi útil, considere dar uma estrela!

**DFIR Forensics Toolkit** • v2.0.0 • © 2025 Escanearcpl

</div>
