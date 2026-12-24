# SOC AudiDashboard

![CI](https://github.com/n4nd00o/soc-audidashboard/actions/workflows/ci.yml/badge.svg)

**Audite servidores, sites e contas de nuvem a partir do seu computador e veja o nível de ameaça
num painel único.** Projeto estudantil e open source · [English version](README.en.md)

> **AVISO DE USO ÉTICO E AUTORIZADO.** Use esta ferramenta **somente** em sistemas que você
> possui ou para os quais tem **autorização explícita e por escrito** para auditar. Auditar sem
> autorização pode ser crime; os autores não se responsabilizam pelo mau uso. Projeto estudantil,
> feito para portfólio: não é um produto certificado e não tem garantia.

![Visão geral do dashboard: pontuação de ameaça, achados por severidade e tendência de 30 dias](docs/img/dashboard-overview.png)

## O que é

Equipes de TI e segurança acumulam scripts de auditoria (Bash, PowerShell, Python) espalhados e
executados à mão. O SOC AudiDashboard transforma esses scripts em **plugins** de um só
aplicativo: o analista audita a partir da própria máquina, e os achados vão, já sem segredos nem
dados pessoais, para um **dashboard** que mostra o nível de ameaça e o que corrigir primeiro.

## O que faz

- **27 plugins de auditoria**: sites e TLS, portas, servidores Linux (SSH) e Windows (WinRM) e
  contas **AWS, Azure e GCP**, só com leitura.
- **Dashboard central**: pontuação por ativo, tendência, ciclo de vida dos achados (aberto,
  reconhecido, resolvido, falso positivo, risco aceito) e trilha de auditoria.
- **Execução segura**: o código de cada plugin pode ser revisto antes de rodar, o catálogo é
  assinado, e as senhas ficam no chaveiro do sistema, nunca no servidor.
- **CLI e app desktop** (Windows, macOS e Linux), com o mesmo cliente por baixo.
- **Alinhado a CIS, ISO 27001/27002 e LGPD**, sem alegar certificação.

<p>
  <img src="docs/img/dashboard-findings.png" width="49%"
       alt="Lista de achados abertos, ordenados por severidade, com ativo e plugin">
  <img src="docs/img/desktop-cloud-consent.png" width="49%"
       alt="App desktop pedindo consentimento antes de entregar um token de nuvem a um plugin, exibido como plugin da comunidade para ilustrar">
</p>

## Comece em 4 passos

1. **Instale o servidor** com um arquivo e um comando, sem clonar nem gerar senhas:
   [Instalar em 10 minutos](docs/install.md). Para testar tudo, passo a passo e de graça, siga o
   [Roteiro de testes](docs/lab.md).
2. **Baixe o app** para Windows, macOS ou Linux na página de [Releases](../../releases)
   (detalhes em [Baixar o app](#baixar-o-app)).
3. **Veja tudo funcionando** com a [demo em 5 minutos](#demo-em-5-minutos): servidor, dashboard e
   alvos de laboratório em containers na sua máquina.
4. **Audite a sua nuvem** com uma conta só de leitura: [Auditoria de nuvem](#auditoria-de-nuvem).

Mais telas em [docs/img](docs/img/README.md).

## Arquitetura

```
┌──── Máquina do analista ─────┐            ┌──────────── Servidor (docker compose) ────────────────────┐
│ CLI `audidash` + app desktop │            │ Caddy                                                      │
│  ├ catálogo/plugins assinados│  mTLS      │  ├ :9443  API dos dispositivos (mTLS obrigatório)          │
│  ├ runner (subprocesso,      │ ─────────► │  └ :8443  dashboard + /enroll (TLS, sem /api)  ◄── navegador
│  │  timeout, sem shell)      │  :9443     │        │ rede interna + segredo do proxy                   │
│  ├ SSH/WinRM (remoto)        │            │ App FastAPI + HTMX (API /api/v1, dashboard, sessão + TOTP) │
│  ├ sanitizer (segredos/PII)  │            │ App FastAPI + HTMX (API /api/v1, dashboard, sessão + TOTP) │
│  └ cert de dispositivo (CA)  │            │        │                                                   │
└──────────────────────────────┘            │ PostgreSQL (ativos, achados, execuções, usuários, auditoria)│
        │ rede                              │ CA interna (EC P-256, emite certificados de dispositivo)   │
        ▼                                   └────────────────────────────────────────────────────────────┘
   Alvos auditados: locais (web, TLS, portas, ...) e remotos (SSH/WinRM: o script roda no alvo)
```

O que existe hoje (`0.8.0-rc.1`):

- **Servidor** (`packages/audidash-server`): API de ingestão (`/api/v1`, com deduplicação e
  resolução automática de achados) e **dashboard** FastAPI + HTMX: visão geral (medidor e
  tendência em SVG), ativos, achados com ciclo de vida, execuções, lista de plugins permitidos,
  dispositivos/tokens de inscrição, usuários e visualizador da trilha de auditoria.
- **Autenticação**: Argon2id, TOTP obrigatório, bloqueio de conta, limite de tentativas,
  sessões com CSRF e papéis (RBAC); trilha de auditoria encadeada por hash (`audit verify`).
- **Dispositivos**: CA interna, inscrição com token de uso único + verificação da impressão
  digital da CA, mTLS terminado no Caddy (`deploy/`).
- **Cliente** (`packages/audidash-core`): `audidash enroll | login | assets | run --upload | demo
  | plugins list --sync-verified | remote | cloud | creds | hostkeys`.
- **App desktop** (`packages/audidash-desktop`, PySide6): catálogo com revisão do código-fonte,
  alvos, execução com cancelamento, resultados com histórico local e pontuação, e conta
  (inscrição do dispositivo, login com TOTP, sincronização de plugins verificados). Reutiliza o
  mesmo cliente da CLI (`audidash_core.client.service`). Veja [docs/desktop.md](docs/desktop.md).
- **Execução remota** (`execution: remote`, Plano 4): o plugin roda **no alvo**, por SSH (plugins
  Bash) ou WinRM/PSRP (plugins PowerShell, somente HTTPS com certificado verificado). Credenciais
  ficam no chaveiro do sistema, a chave de host é confirmada na primeira conexão (TOFU) e nada é
  gravado no alvo. Onda 1: 6 plugins Linux e 5 Windows, assinados no catálogo como
  `official`. Veja [Execução remota](#execução-remota) e [SECURITY.md](SECURITY.md).
- **Auditoria de nuvem** (`connection: cloud_api`): 13 plugins só de leitura para AWS, Azure e
  GCP, com conta fixada por ativo, tokens temporários e consentimento por token. Veja
  [Auditoria de nuvem](#auditoria-de-nuvem).

## Raiz de confiança

O nível de confiança (`official`, `verified`, `community`) vem do catálogo assinado (Ed25519), nunca do
manifesto do plugin. Os plugins incluídos são assinados com a chave do projeto
(`packages/audidash-core/src/audidash_core/keys/catalog.pub`) e aparecem como `official`; os demais
são `community` e pedem confirmação. Detalhes em [docs/plugins.md](docs/plugins.md#níveis-de-confiança).

## Alinhamento com ISO 27001/27002 e LGPD

O projeto *se alinha* a controles da ISO/IEC 27001/27002 e a princípios da LGPD (minimização,
sanitização na origem, segurança por design). Isso **não** é certificação nem parecer jurídico;
é apenas uma referência de projeto.

## Baixar o app

Os binários do app desktop ficam na página de [Releases](../../releases) do repositório,
junto com o `SHA256SUMS.txt`:

- **Windows:** `audidash-desktop-<versão>-windows-setup.exe`, um instalador que não pede
  administrador (cria o atalho no menu Iniciar e o desinstalador). O `.zip` continua como
  versão portátil.
- **macOS:** `audidash-desktop-<versão>-macos.dmg` (ou o `.zip`).
- **Linux:** `audidash-desktop-<versão>-linux.tar.gz`: extraia e rode `audidash-desktop`.

- **Binários sem assinatura.** Este é um projeto estudantil: os binários **não** são assinados
  digitalmente, então o sistema vai avisar.
  - Windows (SmartScreen): "Mais informações" › **Executar assim mesmo**.
  - macOS (só Apple Silicon): confira o hash, abra o `.dmg` e rode no Terminal, uma linha por vez:

    ```bash
    cp -R "/Volumes/SOC AudiDashboard" ~/AudiDashboard
    xattr -dr com.apple.quarantine ~/AudiDashboard
    ~/AudiDashboard/audidash-desktop
    ```

    A segunda linha retira o bloqueio do macOS para apps não assinados. Para abrir de novo, use só a
    terceira. Para atualizar, apague antes a pasta `~/AudiDashboard`.
- **Confira o hash antes de abrir.** Baixe também o `SHA256SUMS.txt` e compare:
  `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux), `shasum -a 256 --ignore-missing -c SHA256SUMS.txt`
  (macOS) ou `Get-FileHash <arquivo>` no PowerShell (Windows) contra a linha do seu arquivo.
- **Não precisa instalar Python.** O app traz um Python 3.12 portátil (fixado e conferido por
  SHA-256 no build) e o usa para os plugins em Python. Um Python escolhido em
  Conta › Configurações continua tendo prioridade.

## App desktop

O app desktop (PySide6) faz o mesmo que a CLI com uma interface gráfica, em cinco páginas:

- **Catálogo**: plugins com nível de confiança, parâmetros, permissões e **revisão do
  código-fonte** (com avisos de caracteres Unicode de controle, "Trojan Source", e de integridade).
- **Alvos**: ativos do servidor (depois do login) e alvos locais; em cada ativo, a conexão
  remota ("Conexão remota…"), a conta de nuvem ("Conexão de nuvem…") e as credenciais no
  chaveiro ("Credenciais…").
- **Executar**: confirmação das permissões, revisão obrigatória de plugins da comunidade,
  cancelamento e envio opcional ao servidor.
- **Resultados**: histórico local (últimas 50 execuções), pontuação, exportar JSON e reenviar.
- **Conta**: assistente de inscrição (impressão digital da CA conferida antes do token), login
  com TOTP, estado da sessão, sincronização de plugins verificados e **Configurações**
  (diretório de plugins, Python 3.12+, tema).

Para rodar a partir do código-fonte: `uv sync` e depois `uv run audidash-desktop`
(`uv run audidash-desktop --version` imprime a versão no Linux e no macOS; no Windows o app
não tem console). Guia completo em
[docs/desktop.md](docs/desktop.md). Telas em [`docs/img`](docs/img/README.md).

## Demo em 5 minutos

Requer **Docker** (Compose v2), Python 3.12+ e [uv](https://docs.astral.sh/uv/). Tudo roda em
`localhost`; os alvos de laboratório são **intencionalmente vulneráveis** e ficam presos a
`127.0.0.1`. Detalhes e portas em [`deploy/README.md`](deploy/README.md).

```bash
git clone https://github.com/n4nd00o/soc-audidashboard.git
cd soc-audidashboard
uv sync

# 1. segredos (URL-safe, >= 32 caracteres): substitua cada CHANGE_ME por um valor gerado com
#    python -c "import secrets;print(secrets.token_urlsafe(48))"
cp deploy/.env.example deploy/.env

# 2. suba a pilha (PostgreSQL + servidor + Caddy + 3 alvos de laboratório)
docker compose -f deploy/docker-compose.yml up -d --build

# 3. conta de administrador (pede a senha e mostra o segredo TOTP)
docker compose -f deploy/docker-compose.yml exec server audidash-server create-admin --username admin

# 4. impressão digital da CA interna e token de inscrição (exibido uma única vez)
docker compose -f deploy/docker-compose.yml exec server audidash-server show-ca-fingerprint
docker compose -f deploy/docker-compose.yml exec server audidash-server create-enrollment-token --created-by admin

# 5. no host: inscreva este computador, faça login e rode a demo contra os alvos de laboratório
uv run audidash enroll --server https://localhost:8443 --api https://localhost:9443 \
    --name meu-notebook --ca-fingerprint <SHA-256>   # pede o token do passo 4
uv run audidash login
uv run audidash demo
```

Abra <https://localhost:8443> (o navegador avisará sobre a CA interna do AudiDashboard), entre com o
administrador e o código TOTP e veja ativos, achados e execuções. Para apagar tudo:
`docker compose -f deploy/docker-compose.yml down -v`.

> As capturas de tela do README vêm de dados fictícios e podem ser geradas de novo com os scripts
> de [`tools/screenshots`](tools/screenshots/README.md).

## Execução remota

Um plugin `execution: remote` roda **no alvo**: o script vai pelo stdin de uma sessão SSH (alvos
Linux, plugins Bash) ou por PSRP/WinRM (alvos Windows, plugins PowerShell), e o JSON volta pela
mesma sessão. Nada é gravado no disco do alvo. As credenciais ficam no chaveiro do sistema
operacional, nunca no argv, no ambiente ou no servidor. O ativo precisa existir no servidor
(`enroll` e `login` antes), porque o endereço vem dele.

```bash
uv run audidash login                                      # sessão no servidor (os ativos vêm dele)
uv run audidash remote set srv-linux --user auditor        # SSH; host e porta ficam fixados no ativo
uv run audidash creds set srv-linux ssh_password           # senha pedida de forma oculta
uv run audidash run linux-ssh-hardening --asset srv-linux  # 1ª vez: confira a impressão digital
uv run audidash hostkeys list                              # chaves de host confiáveis
```

- A primeira conexão mostra a impressão digital SHA-256 da chave de host, com **Cancelar** como
  padrão. Uma chave que mudou é recusada e nada é enviado: remova a antiga com
  `audidash hostkeys forget <host>` antes de tentar de novo. `--yes` nunca confia numa chave de
  host, e as perguntas exigem um terminal.
- Plugins com `privilege: root` rodam com `sudo -n` no alvo. Isso exige uma regra NOPASSWD e
  equivale a root: use uma conta de auditoria dedicada. A execução pede confirmação.
- WinRM aceita só HTTPS com certificado verificado e autenticação Negotiate ou Kerberos.
  **Ainda não foi testado contra um Windows Server real** (só com simulações e saídas gravadas).
  Detalhes em [SECURITY.md](SECURITY.md).
- Lista completa de flags: `audidash remote --help`, `audidash creds --help` e
  `audidash hostkeys --help`. Guia dos plugins remotos em [docs/plugins.md](docs/plugins.md).

## Auditoria de nuvem

Os 13 plugins `cloud_api` auditam contas **AWS**, assinaturas **Azure** e projetos **GCP** só por
leitura. Eles rodam na sua máquina e recebem apenas **tokens temporários**: as chaves de longa
duração ficam no chaveiro do sistema e nunca vão ao plugin nem ao servidor. Lista e limites em
[docs/plugins.md](docs/plugins.md).

1. **Crie uma identidade só de leitura**, usada apenas para a auditoria. Ela é a proteção real:
   um token vale para tudo o que essa identidade alcança.
   - AWS: um usuário ou papel IAM com a política gerenciada `SecurityAudit`.
   - Azure: um registro de app com as funções `Reader` e `Security Reader` na assinatura. Para
     `azure-users-without-mfa`, as permissões de aplicação `AuditLog.Read.All` e
     `UserAuthenticationMethod.Read.All` no Microsoft Graph (o relatório exige Entra ID P1 ou P2).
   - GCP: uma conta de serviço com `roles/viewer` e `roles/iam.securityReviewer` no projeto.
2. **Cadastre o ativo no servidor** com o tipo `aws`, `azure` ou `gcp` e, como endereço, o id da
   conta (12 dígitos), o GUID da assinatura ou o id do projeto.
3. **Fixe a conta e guarde as credenciais**:

```bash
uv run audidash login
uv run audidash cloud set prod-aws --regions us-east-1,sa-east-1   # fixa a conta do ativo
uv run audidash creds set prod-aws aws_access_key_id               # valores pedidos de forma oculta
uv run audidash creds set prod-aws aws_secret_access_key
uv run audidash run aws-s3-public-buckets --asset prod-aws --upload
```

- Na Azure, as credenciais são `azure_tenant_id`, `azure_client_id` e `azure_client_secret`. No
  GCP, `gcp_service_account_key` é o **caminho** do arquivo JSON da chave, que deve ficar numa
  pasta só sua. Na AWS, `aws_role_arn` e `aws_external_id` são opcionais.
- **Conta fixada.** O token só é emitido depois de conferir que as credenciais pertencem à conta
  fixada. Se o servidor mudar o endereço do ativo, a execução é bloqueada. Trocar a conta fixada
  pede uma confirmação que mostra a antiga e a nova; `--yes` não basta.
- **Consentimento.** Plugins `official` e `verified` recebem os tokens que declaram. Um plugin
  `community` só recebe o token que você autorizar, um por um, num terminal; `--yes` nunca
  autoriza.
- **Verificação parcial.** Se uma região, um bucket ou uma conta falhar, o plugin mostra o resto
  e cria um achado informativo `*-PARTIAL-CHECK` dizendo o que faltou e por quê. Enquanto ele
  aparecer, o servidor não marca os outros achados do plugin como resolvidos: corrija a permissão
  ou resolva-os à mão no dashboard.
- No app desktop: **Alvos › Conexão de nuvem…** e **Credenciais…**. Veja
  [docs/desktop.md](docs/desktop.md).
- **Ainda não testado em contas reais.** A AWS foi testada com o simulador `moto`; Azure e GCP, só
  com respostas gravadas.

## Desenvolvimento local

```bash
uv sync
uv run pytest -q
uv run audidash plugins list
uv run audidash plugins show http-security-headers
uv run audidash run http-security-headers --target example.com --target-type web \
    --param url=https://example.com --yes
```

Credenciais **não** são aceitas pela linha de comando (vazariam no histórico do shell e no argv).
A suíte de testes do servidor usa SQLite por padrão; o CI também a executa contra PostgreSQL
(`AUDIDASH_TEST_DATABASE_URL`). Atenção: as fixtures **apagam o schema `public`** desse banco, por
isso só aceitam um banco descartável cujo nome termine em `_test` (ou contenha `test` em
`localhost`); qualquer outro nome aborta a execução.

## Como escrever um plugin

Plugins são scripts em qualquer linguagem com um manifesto e saída JSON. Veja o guia em
[`docs/plugins.md`](docs/plugins.md).

## Roadmap

- **Plano 1** (`0.1.0-alpha.1`): fundação e núcleo (schemas, runner, sanitizer, scoring, SDK, CLI).
- **Plano 2** (`0.2.0-alpha.1`): servidor e dashboard (API, PostgreSQL, CA interna e mTLS, MFA,
  auditoria, demonstração com Docker Compose).
- **Plano 3** (`0.3.0-alpha.1`): app desktop (PySide6) reutilizando o cliente da CLI, com
  binários sem assinatura publicados por tag.
- **Plano 4** (`0.4.0-alpha.1`): execução remota por SSH (Linux) e WinRM (Windows, só HTTPS),
  credenciais no chaveiro do sistema e a onda 1 de plugins (6 Linux, 5 Windows), assinados no
  catálogo oficial.
- **Plano 5** (`0.5.0-alpha.1`): auditoria de nuvem com 13 plugins só de leitura (6 AWS, 4 Azure,
  3 GCP), conta fixada, tokens temporários e verificação parcial que mantém os demais achados abertos.
- **Marco 5**: isolamento de plugins. Cada plugin local roda isolado e não lê os seus arquivos
  nem o chaveiro: AppContainer no Windows, bubblewrap no Linux (Landlock sem ele, protegendo só
  os arquivos) e `sandbox-exec` no macOS. Sem isolamento, plugins `community` não rodam
  (`audidash sandbox status`).
- **Marco 6**: alertas. Quando uma execução abre achados críticos, o servidor avisa a equipe
  por webhook (Slack, Teams, Discord ou JSON) ou e-mail, sem evidência e sem expor tokens.
- **Marco 7**: SSO. A equipe entra com a conta corporativa (OpenID Connect: Entra ID, Okta,
  Keycloak), com o perfil vindo dos grupos; a CLI e o desktop usam um código de login de uso
  único. As contas locais continuam funcionando.
- **Marco 8**: instalação fácil. O servidor sobe com um arquivo e um comando, o primeiro
  administrador é criado no navegador, o computador entra colando um convite e o app tem
  instalador com Python embutido ([Instalar em 10 minutos](docs/install.md)).
- **Marco 9**: segurança comprovada. Dependências conferidas em bases públicas, ataques
  automáticos a cada mudança (ZAP, fuzzing, vazamento de dados), releases com SBOM e assinatura,
  e segurança da conta: trocar a senha, recuperar o acesso, confirmar ações críticas e auditoria
  protegida por chave.
- **Marco 10**: laboratório gratuito ([docs/lab.md](docs/lab.md)). SSO, alertas, nuvens simuladas e
  um Windows descartável, com um roteiro para testar tudo sozinho.
- **Marco 11** (`0.8.0-rc.1`): auditoria final, privacidade (ver, baixar e remover os próprios
  dados) e aviso quando o próprio painel parece atacado. Não é uma auditoria externa.

## Contribuindo e segurança

Veja [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) e
[SECURITY.md](SECURITY.md). Vulnerabilidades: use o relato privado do GitHub, nunca issues públicas. Autoavaliação [OWASP ASVS nível 2](docs/security/asvs.md), com o que falta, e
[modelo de ameaças](docs/security/threat-model.md).

## Licença

Apache-2.0. Copyright 2026 SOC AudiDashboard contributors. Veja [LICENSE](LICENSE).
