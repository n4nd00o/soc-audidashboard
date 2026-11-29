# Plan: Plano 5 — plugins de nuvem (AWS, Azure, GCP)

**Source**: design spec `docs/superpowers/specs/2026-11-25-soc-audidashboard-design.md` (§9 onda 2, §12.1 modo `local`, credenciais efêmeras por stdin)
**Selected Milestone**: Plano 5 → `0.5.0-alpha.1`
**Complexity**: Large
**Workflow**: ECC — `/ecc:plan` → `tdd-workflow` (RED → GREEN → refactor; mínimo de 80%, gate do repositório 85%) → `code-reviewer` + `python-reviewer` + `security-reviewer` → Conventional Commits → PR.

**Aprovado em 2026-11-29.** Decisões do usuário:
- **APIs:** REST direto, sem os SDKs oficiais. Os plugins usam só a stdlib e o `audidash-sdk`.
- **Credenciais:** ficam no keyring, por ativo. O plugin só recebe os nomes que o manifesto permite.
- **Escopo:** a onda 2 inteira (AWS, Azure e GCP).
- **AWS AssumeRole:** suportado como opção (`aws_role_arn`, com `aws_external_id` opcional); sem ele, `GetSessionToken`.

## Summary

Plugins Python locais (`execution: local`, `connection: cloud_api`) auditam contas AWS, assinaturas Azure (mais o tenant Entra ID) e projetos GCP por meio das APIs REST oficiais.

As chaves de longo prazo ficam no keyring. Um **broker de tokens no core**, que tem `cryptography`, troca essas chaves por credenciais de curta duração antes da execução:
- AWS: STS `GetSessionToken`.
- Azure: OAuth2 client credentials.
- GCP: JWT de service account assinado em RS256.

O plugin só recebe esses tokens efêmeros, pelo stdin e pela allowlist do manifesto. Ele nunca vê a chave secreta.

O SDK ganha:
- um cliente HTTPS restrito (TLS verificado, hosts permitidos por provedor, sem seguir redirecionamento para outro host, limites de tamanho e de tempo);
- assinatura AWS SigV4 em HMAC, que a stdlib oferece.

## Patterns to Mirror

| Category | Source | Pattern |
|---|---|---|
| Plugin Python | `plugins/http-security-headers/` (`plugin.yaml`, `run.py`) | Usa `audidash_sdk.run(main)` com `Reporter.add` e `warn`. O manifesto lista o sha256 de cada arquivo e declara `connection` e `permissions`. |
| SDK | `packages/audidash-sdk/src/audidash_sdk/__init__.py` (`read_input`, `Reporter`, `run`) | Só stdlib, porque o SDK é copiado para o runner isolado (`_stage_sdk`, `runner.py:111`). |
| Payload e allowlist | `runner_common.py:107` (`_payload(run_input, credential_names)`), `remote/run.py:110` | Só os nomes de credencial permitidos entram no payload. Hoje o modo local **não** aplica a allowlist, e o Plano 5 passa a aplicar. |
| Credenciais | `credentials.py` (keyring por ativo, `TRANSPORT_SECRET_NAMES`, `SecretTooShort`) | Valores em `SecretStr`, nomes validados, índice protegido por lock. |
| Config local por ativo | `client/remote_targets.py` (JSON 0600, lock, endereço fixado) | Sem segredos e com o identificador do alvo fixado. Se o servidor mudar o endereço, a execução é bloqueada. |
| Fachada | `client/remote.py` (`run_remote_for_asset`, `resolve_asset`) | CLI e desktop chamam a mesma fachada, e ativos ambíguos são recusados. |
| CLI | `cli_parser.py`, `cli_remote.py` (`remote set/show/rm`, `creds set`) | Segredos só por getpass, nunca por argv. Prompts exigem TTY. |
| Desktop | `dialogs/remote_target.py`, `dialogs/credentials.py`, `pages/targets.py` | Diálogos com `WA_DeleteOnClose`, texto puro e keyring numa thread. |
| Motivos | `audidash_core/messages.py` | Mensagens PT-BR compartilhadas pela CLI e pelo desktop. |
| Testes de plugin | `plugins/tests/conftest.py` (`run_plugin`, servidores HTTP locais), `test_http_security_headers.py` | Servidores de fixture em 127.0.0.1. Ganchos de teste só valem com `AUDIDASH_FIXTURE_MODE=1`. |

## Decisões de projeto (propostas)

1. **Broker de tokens no core** (`audidash_core/cloud/broker.py`):
   - **AWS:**
     - Guardados no keyring: `aws_access_key_id` e `aws_secret_access_key`.
     - O broker chama STS `GetSessionToken` com duração de 900 s.
     - O plugin recebe `aws_session` (id, secret e token temporários).
     - Opcional: `aws_role_arn` para `AssumeRole`, útil em contas de auditoria.
   - **Azure:**
     - Guardados no keyring: `azure_tenant_id`, `azure_client_id` e `azure_client_secret`.
     - O broker faz o fluxo client credentials em `login.microsoftonline.com`.
     - O plugin recebe `azure_arm_token` (escopo `https://management.azure.com/.default`) e, se o manifesto pedir, `azure_graph_token` (`https://graph.microsoft.com/.default`).
   - **GCP:**
     - Guardado no keyring: `gcp_service_account_key`, que é o **caminho** do JSON, como o `ssh_key`.
     - O broker assina o JWT RS256 com `cryptography` e troca em `oauth2.googleapis.com`.
     - O plugin recebe `gcp_token` com escopo `cloud-platform.read-only`.
   - **Regras gerais:**
     - Os tokens vivem só durante a execução e entram no `_Scrubber`.
     - As chaves de longo prazo nunca entram no payload. Elas vão para um conjunto reservado `BROKER_SECRET_NAMES`, como o `TRANSPORT_SECRET_NAMES`.
2. **SDK HTTP restrito** (`audidash_sdk/http.py`, só stdlib):
   - `urllib` com `ssl.create_default_context()`, timeout, limite de resposta (por exemplo, 8 MiB) e paginação.
   - Hosts permitidos por provedor (`*.amazonaws.com`, `management.azure.com`, `graph.microsoft.com`, `*.googleapis.com`).
   - Redirecionamento só para o mesmo host permitido.
   - Em testes, a URL base pode ser trocada, mas só com `AUDIDASH_FIXTURE_MODE=1` (mesmo modelo dos ganchos do Plano 4).
   - `audidash_sdk/aws.py`: assinatura SigV4, validada contra os vetores de teste publicados pela AWS, mais helpers de query, JSON e XML (`xml.etree` com proteção contra entidades: rejeitar DOCTYPE).
   - `audidash_sdk/azure.py` e `audidash_sdk/gcp.py`: helpers de bearer token e paginação (`nextLink`, `nextPageToken`).
3. **Ativos de nuvem:**
   - Tipos `aws`, `azure` e `gcp` (já existem em `TargetType`).
   - O endereço do ativo é o account ID, o subscription ID ou o project ID.
   - Configuração local `cloud_targets.json`, sem segredos: provedor, identificador fixado e regiões (AWS).
   - O broker confere o identificador:
     - AWS: o `GetCallerIdentity.Account` precisa ser igual ao fixado.
     - Azure: a assinatura precisa existir com aquele id.
     - GCP: o projeto precisa ser igual ao fixado.
     - Se não conferir, a execução é bloqueada com `cloud_identity_mismatch`. Isso impede auditar ou enviar dados de outra conta por engano.
4. **Allowlist no modo local:** o `run_local` passa a aplicar `manifest.credentials`, como o remoto. Os plugins locais atuais não usam credenciais, então nada quebra (teste de regressão).
5. **Permissões mínimas documentadas:**
   - AWS: `SecurityAudit` (política gerenciada) mais `sts:GetSessionToken`.
   - Azure: `Reader` na assinatura, mais `Security Reader` para o Defender. Para o Graph: `AuditLog.Read.All` e `UserAuthenticationMethod.Read.All`, para o relatório de MFA.
   - GCP: `roles/viewer` e `roles/iam.securityReviewer`.
   - Recomendação: contas dedicadas, só de leitura.
6. **Somente leitura:** os plugins só fazem chamadas `List*`, `Get*` e `Describe*`. Um teste estático varre os scripts e recusa chamadas de escrita (`Put`, `Create`, `Delete`, `Update`, `POST` fora da troca de token).

## Files to Change

| File | Action | Why |
|---|---|---|
| `packages/audidash-sdk/src/audidash_sdk/http.py`, `aws.py`, `azure.py`, `gcp.py` | CREATE | Cliente HTTPS restrito, SigV4 e helpers por provedor (só stdlib) |
| `packages/audidash-core/src/audidash_core/cloud/{__init__,broker,targets}.py` | CREATE | Broker de tokens e configuração local por ativo |
| `packages/audidash-core/src/audidash_core/credentials.py` | UPDATE | `BROKER_SECRET_NAMES`; tipos de credencial de nuvem; `gcp_service_account_key` guardado como caminho |
| `packages/audidash-core/src/audidash_core/runner.py`, `runner_common.py` | UPDATE | Allowlist no modo local; tokens efêmeros no scrubber |
| `packages/audidash-core/src/audidash_core/client/cloud.py` | CREATE | Fachada `run_cloud_for_asset`, compartilhada pela CLI e pelo desktop |
| `packages/audidash-core/src/audidash_core/cli_cloud.py`, `cli_parser.py` | CREATE/UPDATE | `audidash cloud set/show/rm`; `creds set` com os nomes de nuvem |
| `packages/audidash-core/src/audidash_core/messages.py` | UPDATE | Motivos novos: `cloud_not_configured`, `cloud_identity_mismatch`, `cloud_auth_failed`, `cloud_token_failed`, `cloud_permission_denied` |
| `packages/audidash-desktop/src/audidash_desktop/dialogs/cloud_target.py`, `pages/targets.py` | CREATE/UPDATE | "Conexão de nuvem…" e credenciais de nuvem |
| `plugins/aws-*/` (6), `plugins/azure-*/` (4), `plugins/gcp-*/` (3) | CREATE | Onda 2 |
| `plugins/tests/fixtures/{aws,azure,gcp}/`, `plugins/tests/test_{aws,azure,gcp}_plugins.py` | CREATE | Respostas HTTP gravadas e servidor HTTPS local de fixtures |
| `.github/workflows/ci.yml` | UPDATE | Job `aws-moto`: plugins AWS contra `moto` em modo servidor (só no CI) |
| `packaging/audidash-desktop.spec`, `app.py` (`--self-test`) | UPDATE | Garantir que o broker e o SDK novo entram no build |
| Docs (`README*`, `docs/plugins*`, `docs/desktop*`, `SECURITY.md`, `CHANGELOG.md`, `docs/compliance/*`) | UPDATE | Broker, permissões mínimas, plugins novos, ISO e LGPD |
| `packages/*/pyproject.toml`, `uv.lock` | UPDATE | Versão `0.5.0a1`; `moto[server]` só no grupo dev |

## Tasks

### Fase A — SDK (só stdlib)
#### Task 1: `audidash_sdk.http`
- **Action**:
  - Cliente HTTPS com allowlist de hosts, TLS verificado, timeout, limite de tamanho e redirecionamento só para o mesmo host.
  - JSON e XML seguros: rejeitar DOCTYPE e entidades.
  - Override da URL base só com `AUDIDASH_FIXTURE_MODE=1`.
- **Validate**: testes contra um servidor HTTPS local com CA de teste, cobrindo:
  - host fora da allowlist recusado;
  - redirecionamento para outro host recusado;
  - resposta acima do limite cortada com aviso;
  - XML com DOCTYPE recusado.

#### Task 2: AWS SigV4 + helpers
- **Action**:
  - `sign_request` (SigV4).
  - APIs Query (IAM, EC2, STS, RDS) e XML (S3).
  - Paginação (`Marker`, `NextToken`).
- **Validate**: vetores de teste oficiais do SigV4 (`get-vanilla`, `post-x-www-form-urlencoded`) e testes de paginação.

#### Task 3: helpers Azure/GCP
- **Action**: bearer token, `nextLink` e `nextPageToken`, e mapeamento de 401/403 para motivos claros.
- **Validate**: unit tests.

### Fase B — core: broker, allowlist e configuração
#### Task 4: allowlist no modo local
- **Action**: `run_local` usa `_payload(run_input, manifest.credentials)`, e os tokens entram no scrubber.
- **Validate**:
  - plugin local sem allowlist não recebe nada;
  - os plugins existentes não regridem.

#### Task 5: `cloud/broker.py`
- **Action**:
  - AWS STS (`GetSessionToken`; `AssumeRole` opcional) via SigV4, reaproveitando o SDK ou `httpx` do core.
  - Azure client credentials.
  - GCP JWT RS256 com `cryptography`.
  - Checagem de identidade contra o id fixado.
  - Erros mapeados para os motivos novos.
  - Nunca registrar segredos.
- **Validate**:
  - servidores HTTPS locais simulando STS, AAD e o OAuth do Google;
  - checagem de identidade divergente;
  - segredos ausentes de toda saída.
- **Mirror**: `remote/factory.py`, onde as credenciais são lidas só na hora da execução.

#### Task 6: `cloud/targets.py` + fachada `client/cloud.py`
- **Action**:
  - `cloud_targets.json` com escrita atômica, permissão 0600 e lock, guardando provedor, id fixado e regiões.
  - `run_cloud_for_asset`, que resolve o ativo, chama o broker e o `run_plugin` local com a allowlist.
- **Mirror**: `client/remote_targets.py` e `client/remote.py`.
- **Validate**: endereço alterado no servidor bloqueia a execução, e ativo ambíguo é recusado.

### Fase C — CLI e desktop
#### Task 7: CLI
- **Action**:
  - `audidash cloud set <ativo> --provider aws|azure|gcp [--regions …]`, mais `cloud show` e `cloud rm`.
  - `creds set` com os nomes de nuvem, por getpass; para o GCP, o caminho do JSON.
  - `run --asset` para plugins `cloud_api`.
- **Validate**: testes da CLI, cobrindo TTY, `--json` e motivos em PT-BR.

#### Task 8: Desktop
- **Action**: diálogo "Conexão de nuvem…" na página Alvos, tipos de credencial de nuvem no diálogo existente e execução pelo `RunWorker`.
- **Validate**: testes offscreen.

### Fase D — plugins (onda 2) e CI
#### Task 9: AWS (6)
- `aws-s3-public-buckets`: Block Public Access na conta e no bucket, ACL e policy pública. CIS AWS 2.1.4/2.1.5.
- `aws-iam-mfa-and-keys`: usuários com console e sem MFA, chaves com mais de 90 dias, chaves não usadas. CIS 1.10, 1.12–1.14.
- `aws-root-account`: MFA do root, chaves do root, uso recente pelo credential report. CIS 1.4–1.7.
- `aws-security-groups-open`: entrada 0.0.0.0/0 e ::/0 em portas administrativas, por região. CIS 5.2/5.3.
- `aws-cloudtrail`: trilha multi-região ativa, validação de logs e KMS. CIS 3.1–3.2.
- `aws-ebs-rds-encryption`: criptografia padrão do EBS e instâncias RDS sem criptografia. CIS 2.2.1, 2.3.1.

#### Task 10: Azure (4)
- `azure-users-without-mfa`: Graph `reports/authenticationMethods/userRegistrationDetails`. CIS Azure 1.x.
- `azure-storage-public`: `allowBlobPublicAccess`, HTTPS obrigatório e TLS mínimo. CIS 3.x.
- `azure-nsg-open`: entrada de Internet em 22, 3389 e outras portas administrativas. CIS 6.x.
- `azure-defender-plans`: planos do Defender for Cloud desligados. CIS 2.x.

#### Task 11: GCP (3)
- `gcp-buckets-public`: `allUsers` e `allAuthenticatedUsers` na IAM do bucket, e uniform bucket-level access. CIS GCP 5.1/5.2.
- `gcp-service-account-keys`: chaves gerenciadas pelo usuário, idade acima de 90 dias, papéis de admin em service accounts. CIS 1.4–1.7.
- `gcp-firewall-open`: 0.0.0.0/0 em 22, 3389 e portas administrativas. CIS 3.6/3.7.

**Regras para todos os plugins:**
- Só leitura (teste estático).
- Severidades conservadoras.
- Referências CIS + ISO 27002:2022.
- Permissão negada vira achado `info` "verificação parcial (permissão negada: <ação>)", nunca uma quebra.
- Evidência sem dados sensíveis: ARNs e nomes sim, conteúdo de policies não.

#### Task 12: testes e CI
- **Action**:
  - Respostas gravadas por provedor, servidas por um servidor HTTPS local com CA de teste, no modo fixture.
  - Job `aws-moto` no CI: `moto_server` com estado montado por script (bucket público, SG aberto, usuário sem MFA etc.), e os plugins AWS rodando ponta a ponta com SigV4 real contra ele.
- **Validate**: `uv run pytest plugins/tests -q` e o job de CI.

#### Task 13: catálogo
- **Action**: `index.json` preparado. A **assinatura é do mantenedor**, com a chave offline, como no Plano 4.

### Fase E — fechamento
#### Task 14: revisões ECC
- **Action**:
  - `security-reviewer` obrigatório no broker, no cliente HTTP, no SigV4, no XML e no tratamento de tokens.
  - `python-reviewer` e `code-reviewer` em cada fase.
  - Correções com TDD.

#### Task 15: docs, compliance, versão
- **Action**:
  - CHANGELOG `0.5.0-alpha.1` com as limitações conhecidas.
  - Guia de permissões mínimas por provedor.
  - SECURITY: modelo de ameaça do broker e dos tokens.
  - ISO 27002 (5.23 serviços em nuvem, 8.9, 8.15, 8.16) e LGPD.
  - Versão `0.5.0a1`.

## Validation

```bash
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run mypy packages tools
uv run pytest --cov --cov-fail-under=85
uv run bandit -q -r packages plugins tools -x "*/tests/*"
uv run pip-audit
uv run audidash plugins validate plugins
# CI: job aws-moto (moto_server + plugins AWS ponta a ponta)
```

## Risks

| Risk | Likelihood | Mitigation |
|---|---|---|
| Erro sutil na implementação própria do SigV4 | Medium | Vetores de teste oficiais da AWS, mais o job contra `moto` com assinatura validada pelo próprio moto |
| XML hostil (XXE, entity expansion) em respostas da AWS/S3 | Low | Rejeitar DOCTYPE antes do parse e limitar o tamanho da resposta |
| Plugin malicioso usando o token para escrever na nuvem | Medium | Tokens só com escopo de leitura onde o provedor permite (GCP `read-only`; contas `SecurityAudit`/`Reader` documentadas), STS de 15 min, teste estático de só-leitura nos plugins oficiais e confirmação para plugins `community` |
| SSRF: o plugin chamando hosts arbitrários com o token | Medium | Allowlist de hosts no SDK, mais o token só no payload do plugin que o declara |
| Auditar ou enviar a conta errada | Medium | Identidade fixada por ativo e conferida pelo broker (`cloud_identity_mismatch`) |
| Mudanças nas APIs ou paginação incompleta | Medium | Testes de paginação e versões de API fixadas nas URLs |
| Sem contas reais nos testes (Azure e GCP só com respostas gravadas) | High | Declarar no CHANGELOG, como foi com o WinRM; o AWS ganha o `moto` no CI |
| Permissões do Graph para MFA são altas | Medium | Plugin separado, que pede o token Graph só quando o manifesto declara; documentar |
| Assinatura do catálogo depende da chave offline | High (bloqueio) | Mesmo procedimento do Plano 4 |

## Acceptance

- [ ] O broker troca as chaves por tokens de curta duração; o plugin nunca recebe chave de longo prazo (teste)
- [ ] O modo local aplica a allowlist de credenciais
- [ ] 13 plugins de nuvem (6 AWS, 4 Azure, 3 GCP), só leitura, com referências CIS/ISO, assinados no catálogo
- [ ] CLI e desktop configuram e executam ativos de nuvem com a identidade fixada
- [ ] A validação passa, a cobertura é de pelo menos 85% e as revisões ECC não deixam CRITICAL nem HIGH
- [ ] Docs PT+EN, SECURITY, CHANGELOG `0.5.0-alpha.1` e guia de permissões mínimas
