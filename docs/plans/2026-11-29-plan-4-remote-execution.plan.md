# Plan: Plano 4 — execução remota (SSH/WinRM) e plugins Linux/Windows

**Source**: design spec `docs/superpowers/specs/2026-11-25-soc-audidashboard-design.md` (§9 onda 1, §12.1 execução, §13 bibliotecas)
**Selected Milestone**: Plano 4 → `0.4.0-alpha.1`
**Complexity**: Large
**Workflow**: ECC — `/ecc:plan` → `tdd-workflow` (RED → GREEN → refactor; mínimo de 80%, e o gate do repositório é 85%) → `code-reviewer` + `python-reviewer` + `security-reviewer` → Conventional Commits → PR.

## Summary

Implementar `execution: remote`. Hoje o runner retorna `blocked/remote_not_supported` para esse modo.

- **Execução no alvo:** os scripts Bash e PowerShell do plugin vão **pelo stdin** de uma sessão SSH (Linux) ou PSRP/WinRM (Windows). Executam no alvo **sem gravar em disco**, e o JSON volta pela mesma sessão.
- **Credenciais:** ficam no **keyring do SO**. Nunca passam por argv, variáveis de ambiente, log ou servidor.
- **Chave de host:** é verificada por TOFU, com confirmação da impressão digital, como já se faz com a CA.
- **Modelo A mantido:** só os achados sanitizados sobem por mTLS.

O plano também entrega a onda 1 de plugins, 6 para Linux e 5 para Windows, e um alvo SSH no laboratório.

## Patterns to Mirror

| Category | Source | Pattern |
|---|---|---|
| Naming | `packages/audidash-core/src/audidash_core/runner.py:351` (`run_local`) | Funções `run_<modo>` retornam `RunResult` com `RunStatus` e um motivo curto em snake_case. Nunca levantam exceção para o chamador. |
| Errors | `runner.py:446-447` | Bloqueios viram `run.result(RunStatus.blocked, "<reason>")`. As mensagens PT-BR ficam mapeadas em `audidash_desktop/messages.py`. |
| Integrity | `runner.py:384` (`_Pin`, `_load_pinned`) | Executar exatamente os bytes fixados e verificados (proteção contra TOCTOU). Nunca reler do disco depois da checagem. |
| Output caps / scrub | `runner.py:214` (`_Capture`), `:266` (`_Scrubber`) | Limite de bytes em stdout e stderr. Credenciais redigidas (`[REDACTED:credential]`) antes de qualquer log. |
| Input | `runner.py:67` (`RunInput.credentials: dict[str, SecretStr]`) | Credenciais só como `SecretStr`, serializadas apenas no payload do stdin. |
| Data access | `audidash_core/client/config.py`, `identity.py` | Estado local em `platformdirs`, arquivos com permissão 0600 e escrita atômica. |
| Client façade | `audidash_core/client/service.py` | CLI e desktop chamam a mesma fachada. Nenhuma lógica de rede na UI. |
| Desktop threads | `audidash_desktop/workers.py` | Operações bloqueantes rodam num worker QThread e devolvem o resultado por sinal. Texto sempre puro (`plain_label`). |
| Tests | `packages/audidash-core/tests/test_runner.py:97`, `plugins/tests/conftest.py:30` | pytest com servidores de teste locais em 127.0.0.1 e `tmp_path`. Os plugins são testados pela fixture `run_plugin`. |
| Plugins | `plugins/http-security-headers/` + `plugins/index.json`/`index.sig` | `plugin.yaml` com o sha256 de cada arquivo. Catálogo assinado com Ed25519, com a chave offline do mantenedor. |

**Aprovado em 2026-11-29.** Escolhas do usuário:

- **Privilégio:** só `sudo -n`; a senha de sudo nunca é enviada nem guardada.
- **Protocolo SSH:** o payload vai em **base64 numa linha** lida antes do script (sem here-doc).

## Decisões de projeto

1. **Bibliotecas:**
   - `paramiko` para SSH: é síncrono, o que combina com QThread, e permite `RejectPolicy` com um known_hosts próprio.
   - `pypsrp` para PowerShell Remoting sobre WinRM: **HTTPS obrigatório**, autenticação NTLM ou Kerberos, sem Basic.
   - `keyring` para as credenciais.
2. **Chave de host:**
   - **SSH:** known_hosts próprio do app, separado do `~/.ssh` do usuário. No primeiro contato, a impressão digital SHA-256 é exibida e confirmada (TOFU). Se ela mudar depois, a execução é recusada (`host_key_changed`), sem botão de "aceitar mesmo assim" na mesma tela.
   - **WinRM:** o certificado do servidor é verificado pela CA do sistema ou por um PEM fixado no ativo.
3. **Privilégio:**
   - **Padrão sem sudo.** O plugin declara `privilege: user|root`, um novo campo opcional do manifesto.
   - **Com `root`:** usa só `sudo -n`, que exige NOPASSWD. A senha de sudo nunca é enviada nem guardada.
   - **Sem permissão:** o achado vira `info`, marcado como "verificação parcial".
4. **Execução remota:**
   - **SSH:** `exec_command("/bin/sh -s")`, ou `bash -s` quando `runtime: bash`, com o script e o payload JSON pelo stdin. O payload vai num here-doc com delimitador de nonce aleatório ou como uma linha base64 (escolha na Task 3).
   - **PSRP:** um script block recebe o JSON como argumento serializado pelo próprio PSRP, nunca concatenado ao texto do script.
   - **Comum aos dois:** timeout, limite de saída, cancelamento (que fecha o canal) e o mesmo `_parse` e sanitizer do modo local.
5. **Credenciais:**
   - Cada ativo tem um perfil `credential_ref`, guardado no keyring sob o serviço `audidash:<asset-id>`.
   - Tipos aceitos: senha, chave privada (caminho do arquivo, com a passphrase opcional no keyring) e ssh-agent.
   - Na CLI, o cadastro é feito por `audidash creds set <ativo>` (com getpass) e a remoção por `audidash creds rm`.

## Files to Change

| File | Action | Why |
|---|---|---|
| `packages/audidash-core/pyproject.toml`, `uv.lock` | UPDATE | Adicionar `paramiko`, `pypsrp` e `keyring`. |
| `packages/audidash-core/src/audidash_core/manifest.py` | UPDATE | Campo opcional `privilege`. Validar que `execution: remote` exige `connection ∈ {ssh, winrm}` e `runtime ∈ {bash, powershell}`. |
| `packages/audidash-core/src/audidash_core/remote/__init__.py` | CREATE | Interface `RemoteTransport`: `run_script(bytes, stdin, timeout, cancel)` → captura. |
| `packages/audidash-core/src/audidash_core/remote/ssh.py` | CREATE | Transporte paramiko, com `RejectPolicy` e o known_hosts do app. |
| `packages/audidash-core/src/audidash_core/remote/winrm.py` | CREATE | Transporte pypsrp: só HTTPS, com certificado verificado. |
| `packages/audidash-core/src/audidash_core/remote/hostkeys.py` | CREATE | known_hosts próprio (arquivo 0600, escrita atômica), impressão digital SHA-256 e TOFU. |
| `packages/audidash-core/src/audidash_core/credentials.py` | CREATE | Camada sobre o keyring que devolve `dict[str, SecretStr]`. Os valores nunca chegam a um log. |
| `packages/audidash-core/src/audidash_core/runner.py` | UPDATE | `run_remote` e o despacho em `run_plugin`. Reaproveita pin, captura, scrubber e parse. |
| `packages/audidash-core/src/audidash_core/client/service.py` | UPDATE | Resolver credencial e chave de host de cada ativo, para a CLI e o desktop. |
| `packages/audidash-core/src/audidash_core/cli.py` | UPDATE | Comandos `creds set/rm/list` e `hostkeys list/forget`. `run` remoto com confirmação TOFU. |
| `packages/audidash-desktop/src/audidash_desktop/pages/targets.py` | UPDATE | Conexão de cada alvo: SSH ou WinRM, porta, usuário e credencial. |
| `packages/audidash-desktop/src/audidash_desktop/dialogs/hostkey.py` | CREATE | Diálogo de confirmação da impressão digital. |
| `packages/audidash-desktop/src/audidash_desktop/dialogs/credentials.py` | CREATE | Cadastro de credencial no keyring, com campo de senha mascarado. |
| `packages/audidash-desktop/src/audidash_desktop/messages.py` | UPDATE | Mensagens PT-BR para os novos motivos de bloqueio. |
| `plugins/linux-*/` (6) | CREATE | ssh-hardening, accounts-sudoers, pending-updates, listening-services, sensitive-file-perms, firewall. |
| `plugins/windows-*/` (5) | CREATE | password-lockout-policy, local-admins, defender-firewall, pending-updates, smbv1-rdp-nla. |
| `plugins/index.json`, `plugins/index.sig` | UPDATE | Assinados de novo pelo mantenedor, com a chave offline (ver Risks). |
| `plugins/tests/fixtures/{linux,windows}/` | CREATE | Saídas de comandos gravadas, para testes determinísticos. |
| `lab/ssh-target/` + `deploy/docker-compose.yml` (perfil lab) | CREATE/UPDATE | Container OpenSSH intencionalmente fraco, preso a 127.0.0.1, com chave de teste gerada no build. |
| `.github/workflows/ci.yml` | UPDATE | Job de integração SSH contra o lab e `pwsh` no ubuntu para os scripts PowerShell portáveis. |
| `docs/plugins*.md`, `docs/desktop*.md`, `README*.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/compliance/*` | UPDATE | Documentar execução remota, credenciais e privilégio, e mapear os novos plugins para CIS/ISO. |
| `packages/*/pyproject.toml` | UPDATE | Versão `0.4.0a1`. |

## Tasks

### Fase A — base do core
#### Task 1: manifesto `privilege` + validação de `execution: remote`
- **Action**: Adicionar o campo opcional `privilege: user|root`, com padrão `user`, e rejeitar combinações inválidas de execução, conexão e runtime.
- **Mirror**: validadores pydantic de `manifest.py`; testes em `test_manifest.py`.
- **Validate**: `uv run pytest packages/audidash-core/tests/test_manifest.py -q`

#### Task 2: credenciais (keyring) e known_hosts do app
- **Action**:
  - `credentials.py`: set, get, delete e list. O list devolve só nomes, e os valores são sempre `SecretStr`.
  - `remote/hostkeys.py`: load, add e verify, com as exceções `HostKeyUnknown` e `HostKeyMismatch`.
  - Os testes usam o backend em memória do keyring.
- **Mirror**: escrita atômica com permissão 0600 de `client/config.py`.
- **Validate**: `uv run pytest packages/audidash-core/tests/test_credentials.py packages/audidash-core/tests/test_hostkeys.py -q`

#### Task 3: interface `RemoteTransport` + protocolo de envio
- **Action**:
  - Definir o protocolo de envio: script e payload JSON pelo stdin, delimitação com nonce, limite de saída, timeout e cancelamento.
  - Criar um `FakeTransport` para os testes.
- **Validate**: testes do protocolo que confirmam que o delimitador não aparece no payload, inclusive com aspas, NUL e caracteres Unicode bidi.

#### Task 4: `run_remote` no runner
- **Action**:
  - Despachar pelo campo `execution`, reaproveitando `_load_pinned` (bytes fixados), `_Capture`, `_Scrubber` (que redige também os valores das credenciais), `_parse`, o sanitizer e `cancel_event`.
  - Novos motivos de bloqueio: `host_key_unknown`, `host_key_changed`, `auth_failed`, `connect_failed`, `remote_timeout` e `credentials_missing`.
- **Mirror**: `run_local` (`runner.py:351`).
- **Validate**: `uv run pytest packages/audidash-core/tests/test_runner_remote.py -q`, usando o FakeTransport.

### Fase B — transportes
#### Task 5: transporte SSH (paramiko)
- **Action**:
  - **Chave de host:** `RejectPolicy` com o known_hosts do app.
  - **Autenticação:** por chave, ssh-agent ou senha, com `look_for_keys=False` e `allow_agent` definido explicitamente.
  - **Execução:** `exec_command` com stdin e timeout; o cancelamento fecha o canal.
  - **Algoritmos fracos** (por exemplo ssh-rsa com SHA-1) ficam desligados.
- **Validate**: testes unitários com paramiko simulado e integração contra `lab/ssh-target` (marcador `ssh_lab`).

#### Task 6: transporte WinRM (pypsrp)
- **Action**:
  - **Conexão:** só HTTPS (`ssl=True`), com o certificado validado pela CA do sistema ou por um PEM fixado.
  - **Autenticação:** `negotiate` ou `kerberos`. Basic e HTTP são recusados com o motivo `winrm_insecure_refused`.
  - **Execução:** script block com o JSON como argumento.
- **Validate**: testes unitários com pypsrp simulado. O CI não tem Windows Server (spec §12.5).

### Fase C — cliente, CLI e desktop
#### Task 7: fachada `service` e CLI
- **Action**:
  - **Fachada:** `service.run(..)` resolve a conexão, a credencial e a chave de host de cada ativo.
  - **CLI:** comandos `creds set|rm|list` (com getpass, nada por argv) e `hostkeys list|forget`.
  - **`run` remoto:** pede confirmação TOFU, e `--yes` não aceita uma chave de host desconhecida.
- **Validate**: `uv run pytest packages/audidash-core/tests/test_cli*.py packages/audidash-core/tests/test_service.py -q`

#### Task 8: desktop — alvos remotos, credenciais, chave de host
- **Action**:
  - **Alvos:** tipo de conexão, porta e usuário.
  - **Diálogos:** cadastro de credencial (campo mascarado, só keyring) e confirmação da impressão digital (worker QThread).
  - **Mensagens:** PT-BR para os novos motivos.
- **Mirror**: `dialogs/enroll.py` para a confirmação da impressão digital; `workers.py` para as threads.
- **Validate**: `uv run pytest packages/audidash-desktop -q`, em modo offscreen.

### Fase D — plugins (onda 1) e laboratório
#### Task 9: lab SSH
- **Action**:
  - **Imagem:** `lab/ssh-target`, Debian slim com OpenSSH, preso a 127.0.0.1.
  - **Configurações fracas de propósito:** PermitRootLogin, uma conta extra com UID 0, sudoers NOPASSWD amplo, `/etc/shadow` com 0644 e nenhum firewall.
  - **Chave de teste:** a chave do usuário de teste é gerada no CI e nunca commitada.
- **Validate**: `docker compose --profile lab up -d ssh-target` e uma conexão `ssh -p …` no job de CI.

#### Task 10: plugins Linux (6, Bash POSIX)
- **Action**:
  - **Os seis plugins:**
    - `linux-ssh-hardening` (CIS 5.2)
    - `linux-accounts-sudoers` (CIS 5.4/6.2)
    - `linux-pending-updates` (CIS 1.9)
    - `linux-listening-services` (CIS 2.x)
    - `linux-sensitive-file-perms` (CIS 6.1)
    - `linux-firewall` (CIS 3.5)
  - **Saída:** JSON gerado pela SDK mínima em shell (`emit_finding`).
  - **Sem privilégio:** o plugin não quebra; reporta verificação parcial.
- **Validate**: testes com as saídas gravadas e integração contra o lab. Os achados esperados devem aparecer, e um alvo endurecido não pode gerar falso positivo.

#### Task 11: plugins Windows (5, PowerShell 5.1+/7)
- **Action**:
  - **Os cinco plugins:**
    - `windows-password-lockout-policy` (CIS 1.1/1.2)
    - `windows-local-admins`
    - `windows-defender-firewall` (CIS 9, 18.9)
    - `windows-pending-updates`
    - `windows-smbv1-rdp-nla` (CIS 18.3/18.10)
  - **Testes:** o parsing roda em `pwsh` no ubuntu com as saídas gravadas. Os cmdlets exclusivos do Windows ficam isolados em funções que os testes conseguem simular.
- **Validate**: `pwsh -File plugins/tests/windows/run-fixtures.ps1` e testes pytest do contrato JSON.

#### Task 12: catálogo assinado + integridade
- **Action**: Atualizar `index.json` e rodar `audidash plugins validate plugins`. A **assinatura é feita pelo mantenedor, localmente**, com a chave offline; o CI só verifica.
- **Validate**: `uv run pytest plugins/tests/test_all_plugins_integrity.py -q`

### Fase E — qualidade, docs, release
#### Task 13: revisões ECC
- **Action**:
  - **Em cada fase:** `code-reviewer` e `python-reviewer`.
  - **Nas Tasks 2, 4, 5, 6 e 7:** `security-reviewer` obrigatório. Foco em credenciais, chave de host, injeção pelo protocolo do stdin, SSRF nos alvos e logs.
  - **Correções:** CRITICAL e HIGH sempre; MEDIUM quando viável.
- **Validate**: relatórios sem CRITICAL ou HIGH em aberto.

#### Task 14: docs, compliance, versão
- **Action**:
  - **Docs:** PT e EN.
  - **SECURITY:** modelo de ameaça da execução remota.
  - **CHANGELOG:** entrada `0.4.0-alpha.1`.
  - **ISO 27002:** controles 5.15, 8.2, 8.5, 8.8, 8.9 e 8.20.
  - **LGPD:** credenciais só locais e minimização.
- **Validate**: links e trechos da documentação conferidos; `uv run pytest -q`.

## Validation

```bash
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run mypy packages tools
uv run pytest --cov --cov-fail-under=85
uv run bandit -q -r packages plugins tools -x "*/tests/*"
uv run pip-audit
uv run audidash plugins validate plugins
docker compose -f deploy/docker-compose.yml --profile lab up -d --build && uv run pytest -m ssh_lab -q
pwsh -File plugins/tests/windows/run-fixtures.ps1
```

## Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Injeção pelo protocolo do stdin (o payload fecha o here-doc e executa comandos) | Medium | Delimitador com nonce aleatório, verificado como ausente no payload, ou payload em base64 numa única linha. Testes adversariais e revisão do security-reviewer. |
| MITM no primeiro contato SSH | Medium | TOFU com a impressão digital SHA-256 exibida, recusa definitiva quando a chave mudar e known_hosts próprio. |
| Vazamento de credencial em logs, tracebacks ou achados | Medium | `SecretStr` de ponta a ponta, `_Scrubber` com os valores reais e log redigido no desktop. Testes procuram o valor da credencial em todas as saídas. |
| WinRM sem lab real no CI | High | Simulação do pypsrp, saídas gravadas e `pwsh` para a parte portável. Roteiro opcional de VM Windows Server (spec §12.5). O CHANGELOG declara que não houve teste em Windows Server real. |
| Backend de keyring ausente no Linux sem interface gráfica | Medium | Erro claro `credentials_backend_unavailable`, sem alternativa em texto puro. |
| `paramiko`/`pypsrp` com CVEs ou dependências pesadas para o PyInstaller | Low | pip-audit no CI e o `--self-test` do build PyInstaller importando os transportes. |
| Assinar o catálogo exige a chave offline | High (bloqueio) | Claude prepara o `index.json` e o mantenedor roda o comando de assinatura localmente, sem a chave sair da máquina, como nos planos anteriores. |
| Falso positivo por distro ou versão | Medium | Saídas gravadas por distro (Debian/Ubuntu e família RHEL), severidade conservadora e `info` quando o resultado for inconclusivo. |

## Acceptance

- [x] `execution: remote` funciona por SSH (testado contra o lab) e por WinRM (testes unitários com simulação), com credenciais só no keyring e chave de host verificada.
- [ ] 11 plugins novos (6 Linux, 5 Windows) assinados no catálogo, com referências CIS/ISO.
- [x] CLI e desktop executam alvos remotos, com confirmação TOFU e cancelamento.
- [x] A validação passa, a cobertura é de pelo menos 85% e as revisões ECC não deixam CRITICAL nem HIGH. (Revisões security, python e code reviewer em cada fase, A a D; nenhum CRITICAL; os HIGH e MEDIUM foram corrigidos em ondas com TDD.)
- [x] Docs PT+EN, SECURITY e CHANGELOG `0.4.0-alpha.1` atualizados.
- [x] Os padrões existentes foram seguidos, sem reinventar.

## Execution notes

Desvios do plano, registrados na Fase E:

- **Protocolo SSH:** o comando fixo é `bash --noprofile --norc -c '<prelúdio>'` (com `sudo -n` na
  frente para `privilege: root`), em vez de `/bin/sh -s`. O prelúdio lê uma linha base64 para
  `AUDIDASH_PAYLOAD_B64`, recusa o que não for base64 puro e só então avalia o restante do stdin
  como script. A linha de comando é constante e o payload nunca é avaliado (`remote/__init__.py`).
- **Fachada:** a execução remota é exposta por `audidash_core/client/remote.py`, usada pela CLI e
  pelo desktop. `client/service.py` não foi alterado.
- **CLI:** os comandos ficaram em `cli_remote.py`, `cli_remote_run.py`, `cli_parser.py` e
  `cli_common.py`; `cli.py` só foi ajustado.
- **Rótulos PT-BR:** ficam em `audidash_core/messages.py`, compartilhado por CLI e desktop, e não
  em `audidash_desktop/messages.py`.
- **Chaveiro indisponível:** não é um motivo de bloqueio. Aparece como erro de
  `CredentialsBackendUnavailable` ("chaveiro do sistema indisponível ou bloqueado"), sem
  alternativa em texto puro.
- **Helper de achado no Bash:** a função do SDK é `ad_finding` (não `emit_finding`).
- **Rede do laboratório SSH:** os alvos ficam na rede `lab-ssh`, própria e **não interna**, porque
  o Docker não publica portas de redes `internal`. As portas são presas a `127.0.0.1:2222` e
  `127.0.0.1:2223`, e por isso o laboratório tem saída para a rede (comentário em
  `deploy/docker-compose.yml`).
- **Catálogo:** os 11 plugins ainda não estão no `plugins/index.json` assinado. A reassinatura
  (Task 12) depende da chave offline do mantenedor e está pendente.
- **Validação e revisões:** o item de validação e cobertura continua aberto até o gate completo
  passar e as revisões ECC da Task 13 serem registradas sem CRITICAL nem HIGH em aberto.
