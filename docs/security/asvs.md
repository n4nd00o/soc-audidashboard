# OWASP ASVS 4.0.3, nível 2

> Gerado por `tools/asvs_report.py` a partir de `security/asvs.toml`: não edite à mão.
> *EN: self-assessment against every level 2 requirement, with evidence checked by CI. It
> is not a third-party audit or a certification.*

É uma **autoavaliação**, não uma auditoria de terceiros nem uma certificação. Os tópicos
são resumos nossos; o texto oficial está em <https://github.com/OWASP/ASVS/tree/v4.0.3>.
O CI confere que todos os requisitos foram respondidos e que cada arquivo e teste citado
existe.

| Atende | Parcial | Falta | Não se aplica | Total |
|---|---|---|---|---|
| 183 | 40 | 6 | 30 | 259 |

## O que falta

- **V1.7.2** Logs enviados a um sistema remoto: A auditoria fica só no banco; não há exportação para um SIEM ou syslog.
- **V2.4.5** Segredo adicional do servidor no hash (pepper): O hash usa só o salt; falta combinar uma chave guardada fora do banco.
- **V6.4.2** Chaves isoladas da aplicação: As chaves são usadas na memória do processo; não há HSM nem serviço de assinatura separado.
- **V8.3.6** Memória sobrescrita após o uso: O Python não garante apagar segredos da memória.
- **V9.2.4** Revogação de certificados (OCSP): A CA privada não publica CRL nem OCSP; dispositivos revogados são recusados pelo próprio servidor.
- **V11.1.2** Etapas em tempo humano: Não há verificação de velocidade das ações.

## V1. Arquitetura e modelagem de ameaças

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V1.1.1 | Segurança em todas as fases do desenvolvimento | Atende | [CLAUDE.md](../../CLAUDE.md) `security-reviewer`<br>[code-scanning.yml](../../.github/workflows/code-scanning.yml)<br>[supply-chain.yml](../../.github/workflows/supply-chain.yml) |  |
| V1.1.2 | Modelagem de ameaças | Atende | [threat-model.md](../../docs/security/threat-model.md) | Revista a cada marco, não a cada pequena mudança. |
| V1.1.3 | Restrições de segurança nas funcionalidades | Atende | [test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_role_matrix` |  |
| V1.1.4 | Fronteiras de confiança e fluxos documentados | Atende | [threat-model.md](../../docs/security/threat-model.md)<br>[SECURITY.md](../../SECURITY.md) `Trust boundaries` |  |
| V1.1.5 | Análise da arquitetura e dos serviços remotos | Atende | [threat-model.md](../../docs/security/threat-model.md) |  |
| V1.1.6 | Controles centralizados e reutilizados | Atende | [service.py](../../packages/audidash-server/src/audidash_server/auth/service.py) `def authenticate`<br>[rbac.py](../../packages/audidash-server/src/audidash_server/auth/rbac.py) `def require_role`<br>[csrf.py](../../packages/audidash-server/src/audidash_server/auth/csrf.py) `def csrf_protect` |  |
| V1.1.7 | Guia de código seguro para quem desenvolve | Atende | [CONTRIBUTING.md](../../CONTRIBUTING.md)<br>[CLAUDE.md](../../CLAUDE.md) `Rules that must not break` |  |
| V1.2.1 | Contas de sistema próprias e com poucos privilégios | Parcial | [Dockerfile.server](../../deploy/Dockerfile.server) `USER 10001`<br>[Dockerfile.postgres](../../deploy/Dockerfile.postgres) `USER 10001`<br>[Dockerfile.proxy](../../deploy/Dockerfile.proxy) `USER 10001` | Nenhum contêiner roda como root, mas os três usam o mesmo número de usuário (10001). |
| V1.2.2 | Comunicação autenticada e com privilégio mínimo entre componentes | Atende | [test_db_access.py](../../packages/audidash-server/tests/test_db_access.py) `test_the_server_account_cannot`<br>[test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_forged_proxy_headers_rejected`<br>[test_install_compose.py](../../deploy/tests/test_install_compose.py) `test_the_server_never_sees_the_database_owner` | Vale para a instalação de um arquivo só; a do código-fonte, para desenvolvimento, usa uma conta única. |
| V1.2.3 | Um único mecanismo de autenticação | Atende | [service.py](../../packages/audidash-server/src/audidash_server/auth/service.py) `def authenticate`<br>[test_audit.py](../../packages/audidash-server/tests/test_audit.py) `test_login_failure_audited_without_password` |  |
| V1.2.4 | Mesma força em todos os caminhos de login | Atende | [test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_api_login_requires_enrolled_totp`<br>[test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_api_login_wrong_password_counts_and_locks`<br>[test_sso.py](../../packages/audidash-server/tests/test_sso.py) `test_one_factor_at_the_provider_is_refused` | No SSO, o provedor precisa confirmar o segundo fator; só uma opção explícita, registrada em cada login, dispensa isso. |
| V1.4.1 | Acesso decidido no servidor, nunca no cliente | Atende | [rbac.py](../../packages/audidash-server/src/audidash_server/auth/rbac.py)<br>[deps.py](../../packages/audidash-server/src/audidash_server/api/deps.py) `def require_api_role` |  |
| V1.4.4 | Um único mecanismo de controle de acesso | Atende | [rbac.py](../../packages/audidash-server/src/audidash_server/auth/rbac.py) `def require_role`<br>[deps.py](../../packages/audidash-server/src/audidash_server/api/deps.py) `def require_api_role` | Um para o painel e um equivalente para a API. |
| V1.4.5 | Acesso por funcionalidade ou item, não só por perfil | Parcial | [models.py](../../packages/audidash-server/src/audidash_server/models.py) `class Role` | O acesso é só por perfil: toda pessoa com conta vê todos os ativos e achados. |
| V1.5.1 | Regras de tratamento de dados conforme a lei | Atende | [lgpd.md](../../docs/compliance/lgpd.md)<br>[sanitizer.py](../../packages/audidash-core/src/audidash_core/sanitizer.py) |  |
| V1.5.2 | Sem serialização insegura com clientes | Atende | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `model_validate_json` | Só JSON validado por esquema. |
| V1.5.3 | Validação de entrada no servidor | Atende | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `class IngestRequest`<br>[forms.py](../../packages/audidash-server/src/audidash_server/web/forms.py) |  |
| V1.5.4 | Codificação de saída perto do interpretador | Atende | [app.py](../../packages/audidash-server/src/audidash_server/app.py) `autoescape=True` |  |
| V1.6.1 | Política de gestão de chaves | Parcial | [SECURITY.md](../../SECURITY.md) `Internal CA`<br>[threat-model.md](../../docs/security/threat-model.md) | Uso e proteção documentados; falta um ciclo de vida formal, com prazos de troca. |
| V1.6.2 | Segredos em cofre | Parcial | [secrets_files.py](../../packages/audidash-server/src/audidash_server/secrets_files.py)<br>[credentials.py](../../packages/audidash-core/src/audidash_core/credentials.py) | Cliente: chaveiro do sistema. Servidor: arquivos 0400 em volume privado, sem cofre dedicado. |
| V1.6.3 | Troca de chaves com recifragem dos dados | Atende | [test_key_rotation.py](../../packages/audidash-server/tests/test_key_rotation.py) `test_everything_moves_to_the_new_key`<br>[backup.md](../../docs/backup.md) | Chave do servidor: numa transação só. Autoridade certificadora e certificados têm comandos próprios. |
| V1.6.4 | Segredos do cliente tratados como inseguros | Atende | [test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_api_login_issues_device_bound_token`<br>[test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_bearer_from_another_device_rejected` | O token da API é curto e só vale com o certificado do dispositivo. |
| V1.7.1 | Formato comum de log | Parcial | [audit.py](../../packages/audidash-server/src/audidash_server/audit.py) | A auditoria tem formato único; os logs técnicos são texto livre. |
| V1.7.2 | Logs enviados a um sistema remoto | Falta | — | A auditoria fica só no banco; não há exportação para um SIEM ou syslog. |
| V1.8.1 | Dados sensíveis identificados e classificados | Atende | [threat-model.md](../../docs/security/threat-model.md) `Dados e classificação` |  |
| V1.8.2 | Requisitos por nível de proteção | Parcial | [threat-model.md](../../docs/security/threat-model.md) `Dados e classificação` | Definidos no modelo de ameaças; a cifragem do disco fica por conta de quem opera. |
| V1.9.1 | Comunicação cifrada entre componentes | Parcial | [docker-compose.yml](../../deploy/install/docker-compose.yml) `internal: true` | Tudo que sai do computador usa TLS. Proxy, servidor e banco conversam sem TLS numa rede interna do Docker. |
| V1.9.2 | Autenticidade dos dois lados da comunicação | Parcial | [test_ops.py](../../packages/audidash-server/tests/test_ops.py) `test_tls_handshake_against_issued_cert`<br>[test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_client_ip_trusts_forwarded_only_with_proxy_secret` | mTLS com os dispositivos; dentro do Docker, segredo compartilhado e senha, sem certificado. |
| V1.10.1 | Controle de versão com revisão e rastreio | Atende | [CODEOWNERS](../../.github/CODEOWNERS)<br>[CONTRIBUTING.md](../../CONTRIBUTING.md) |  |
| V1.11.1 | Componentes e funções documentados | Atende | [README.md](../../README.md) `Arquitetura` |  |
| V1.11.2 | Fluxos críticos sem estado compartilhado inseguro | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_failure_increment_is_sql_side`<br>[test_hardening.py](../../packages/audidash-server/tests/test_hardening.py) `test_last_admin_guard_locks_rows_with_for_update` |  |
| V1.12.2 | Exibição de arquivos enviados | Não se aplica | — | O servidor não recebe arquivos de usuários. |
| V1.14.1 | Componentes segregados por nível de confiança | Atende | [docker-compose.yml](../../deploy/install/docker-compose.yml) `networks:`<br>[test_install_compose.py](../../deploy/tests/test_install_compose.py) |  |
| V1.14.2 | Binários assinados | Parcial | [release.yml](../../.github/workflows/release.yml) `attest-build-provenance`<br>[catalog.py](../../packages/audidash-core/src/audidash_core/catalog.py) | Plugins assinados e arquivos da release com procedência Sigstore; os instaladores não têm assinatura de código do Windows ou da Apple. |
| V1.14.3 | Pipeline avisa sobre componentes vulneráveis | Atende | [supply-chain.yml](../../.github/workflows/supply-chain.yml)<br>[dependabot.yml](../../.github/dependabot.yml) |  |
| V1.14.4 | Pipeline constrói e verifica a instalação | Atende | [ci.yml](../../.github/workflows/ci.yml) `install-smoke` |  |
| V1.14.5 | Isolamento em contêiner e sandbox | Atende | [docker-compose.yml](../../deploy/install/docker-compose.yml) `cap_drop: [ALL]`<br>[windows.py](../../packages/audidash-core/src/audidash_core/sandbox/windows.py)<br>[test_sandbox_malicious.py](../../packages/audidash-core/tests/test_sandbox_malicious.py) |  |
| V1.14.6 | Sem tecnologias obsoletas no navegador | Atende | [VENDORED.md](../../packages/audidash-server/src/audidash_server/static/VENDORED.md) |  |

## V2. Autenticação

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V2.1.1 | Senha com pelo menos 12 caracteres | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `MIN_LENGTH = 12` |  |
| V2.1.2 | Aceita 64 caracteres e recusa mais de 128 | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `MAX_LENGTH = 128`<br>[test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_a_bad_change_is_refused_and_keeps_the_password` | Vale para senhas novas; as antigas mais longas continuam entrando. |
| V2.1.3 | Senha nunca é cortada | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `def hash_password` |  |
| V2.1.4 | Qualquer caractere Unicode na senha | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `def validate_password` |  |
| V2.1.5 | A pessoa pode trocar a própria senha | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_changing_the_password_ends_every_other_access` | Contas SSO trocam no provedor. |
| V2.1.6 | Troca de senha pede a atual e a nova | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_a_bad_change_is_refused_and_keeps_the_password` | Pede também um código novo do autenticador, menos na troca obrigatória do primeiro acesso. |
| V2.1.7 | Senhas vazadas ou comuns recusadas | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_thousands_of_leaked_passwords_that_fit_the_policy_are_refused`<br>[leaked_passwords.txt](../../packages/audidash-server/src/audidash_server/auth/leaked_passwords.txt) | 10 mil senhas vazadas que passariam nas outras regras, conferidas no próprio servidor. |
| V2.1.8 | Medidor de força da senha | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_password_fields_offer_show_and_strength_without_third_parties`<br>[app.js](../../packages/audidash-server/src/audidash_server/static/js/app.js) | Estimativa simples, no navegador. |
| V2.1.9 | Sem regras de composição | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `def validate_password` |  |
| V2.1.10 | Sem troca periódica obrigatória | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) |  |
| V2.1.11 | Colar e gerenciadores de senha funcionam | Atende | [login.html](../../packages/audidash-server/src/audidash_server/templates/login.html) `current-password`<br>[setup.html](../../packages/audidash-server/src/audidash_server/templates/setup.html) `new-password` |  |
| V2.1.12 | Opção de mostrar a senha digitada | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_password_fields_offer_show_and_strength_without_third_parties`<br>[app.js](../../packages/audidash-server/src/audidash_server/static/js/app.js) |  |
| V2.2.1 | Proteção contra força bruta | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_lockout_after_five_failures`<br>[test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_per_ip_rate_limit` |  |
| V2.2.2 | Sem SMS ou e-mail como fator | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) |  |
| V2.2.3 | Aviso à pessoa quando a autenticação muda | Parcial | [test_sign_in_notice.py](../../packages/audidash-server/tests/test_sign_in_notice.py) `test_the_next_sign_in_shows_the_last_access_and_the_failed_attempts`<br>[test_sign_in_notice.py](../../packages/audidash-server/tests/test_sign_in_notice.py) `test_a_reset_by_an_administrator_is_shown` | O aviso aparece no painel na próxima entrada; as contas não guardam e-mail, então nada é enviado na hora. |
| V2.3.1 | Senhas iniciais aleatórias e de vida curta | Atende | [test_account_recovery.py](../../packages/audidash-server/tests/test_account_recovery.py) `test_the_server_invents_the_first_password_and_shows_it_once`<br>[test_account_recovery.py](../../packages/audidash-server/tests/test_account_recovery.py) `test_a_temporary_password_stops_working_after_a_day` |  |
| V2.3.2 | Chaves físicas (FIDO/U2F) | Parcial | [sso_routes.py](../../packages/audidash-server/src/audidash_server/auth/sso_routes.py) | Só pelo provedor de SSO; as contas locais usam TOTP. |
| V2.3.3 | Aviso antes de vencer um autenticador | Parcial | [routes_devices.py](../../packages/audidash-server/src/audidash_server/web/routes_devices.py) `Certificado expirado` | O painel mostra o certificado vencido, mas não avisa antes dos 90 dias. |
| V2.4.1 | Senha com hash resistente a ataque offline | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_hash_is_argon2id_and_verifies` |  |
| V2.4.2 | Salt único por senha | Atende | [passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `PasswordHasher()` | Argon2id gera 128 bits por senha. |
| V2.4.3 | Iterações de PBKDF2 | Não se aplica | — | Usa Argon2id. |
| V2.4.4 | Custo do bcrypt | Não se aplica | — | Usa Argon2id. |
| V2.4.5 | Segredo adicional do servidor no hash (pepper) | Falta | — | O hash usa só o salt; falta combinar uma chave guardada fora do banco. |
| V2.5.1 | Segredo de ativação nunca enviado em claro | Atende | [first_admin.py](../../packages/audidash-server/src/audidash_server/auth/first_admin.py)<br>[test_first_admin.py](../../packages/audidash-server/tests/test_first_admin.py) `test_the_setup_page_asks_for_the_code_without_showing_it` |  |
| V2.5.2 | Sem dica de senha ou pergunta secreta | Atende | [login.html](../../packages/audidash-server/src/audidash_server/templates/login.html) |  |
| V2.5.3 | Recuperação não revela a senha | Atende | [test_account_recovery.py](../../packages/audidash-server/tests/test_account_recovery.py) `test_an_administrator_resets_someone_elses_access` | A senha antiga nunca é mostrada: o servidor inventa outra, temporária. |
| V2.5.4 | Sem contas padrão ou compartilhadas | Atende | [test_first_admin.py](../../packages/audidash-server/tests/test_first_admin.py) |  |
| V2.5.5 | Aviso quando um fator é trocado | Parcial | [test_sign_in_notice.py](../../packages/audidash-server/tests/test_sign_in_notice.py) `test_a_reset_by_an_administrator_is_shown`<br>[test_sign_in_notice.py](../../packages/audidash-server/tests/test_sign_in_notice.py) `test_enrolling_an_authenticator_is_audited` | Aviso no painel na próxima entrada e registro na auditoria; sem envio na hora. |
| V2.5.6 | Recuperação segura de acesso | Atende | [test_account_recovery.py](../../packages/audidash-server/tests/test_account_recovery.py) `test_an_administrator_resets_someone_elses_access`<br>[test_account_recovery.py](../../packages/audidash-server/tests/test_account_recovery.py) `test_the_server_command_lets_the_last_administrator_back_in` | Só um administrador, com código recente, ou quem opera o servidor. |
| V2.5.7 | Prova de identidade ao repor o segundo fator | Parcial | [test_critical_actions.py](../../packages/audidash-server/tests/test_critical_actions.py) `test_a_critical_action_asks_for_the_code_when_the_last_one_is_old` | O sistema confirma quem é o administrador; conferir quem pediu a reposição é um passo humano. |
| V2.6.1 | Códigos de recuperação de uso único | Não se aplica | — | Não há códigos de recuperação. |
| V2.6.2 | Aleatoriedade dos códigos de recuperação | Não se aplica | — | Não há códigos de recuperação. |
| V2.6.3 | Códigos de recuperação contra ataque offline | Não se aplica | — | Não há códigos de recuperação. |
| V2.7.1 | Sem SMS ou telefone | Atende | [login_codes.py](../../packages/audidash-server/src/audidash_server/auth/login_codes.py) |  |
| V2.7.2 | Código fora de banda expira em 10 minutos | Atende | [login_codes.py](../../packages/audidash-server/src/audidash_server/auth/login_codes.py) `TTL` | Vale 5 minutos. |
| V2.7.3 | Código fora de banda de uso único | Atende | [test_login_codes.py](../../packages/audidash-server/tests/test_login_codes.py) |  |
| V2.7.4 | Canal seguro para o código | Atende | [routes_cli_access.py](../../packages/audidash-server/src/audidash_server/web/routes_cli_access.py) | Mostrado no painel por TLS e trocado com o certificado do dispositivo. |
| V2.7.5 | Só o hash do código é guardado | Atende | [login_codes.py](../../packages/audidash-server/src/audidash_server/auth/login_codes.py) `sha256` |  |
| V2.7.6 | Código gerado com aleatoriedade segura | Atende | [login_codes.py](../../packages/audidash-server/src/audidash_server/auth/login_codes.py) `secrets.choice` |  |
| V2.8.1 | TOTP com validade definida | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_totp_verify_window` |  |
| V2.8.2 | Chave do TOTP muito protegida | Parcial | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_totp_secret_encrypted_at_rest` | Cifrada no banco com chave guardada fora dele; sem módulo de hardware. |
| V2.8.3 | Algoritmos aprovados no TOTP | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) | HMAC-SHA1 do RFC 6238, o que os aplicativos autenticadores suportam. |
| V2.8.4 | Cada TOTP vale uma vez | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_totp_code_cannot_be_replayed` |  |
| V2.8.5 | Reuso de TOTP registrado e avisado | Parcial | [test_audit.py](../../packages/audidash-server/tests/test_audit.py) `test_totp_claim_race_is_audited`<br>[test_sign_in_notice.py](../../packages/audidash-server/tests/test_sign_in_notice.py) `test_the_next_sign_in_shows_the_last_access_and_the_failed_attempts` | Recusado, registrado e contado no aviso da próxima entrada, sem dizer que foi reuso. |
| V2.8.6 | Revogação imediata do segundo fator | Atende | [test_account_recovery.py](../../packages/audidash-server/tests/test_account_recovery.py) `test_an_administrator_resets_someone_elses_access` | Repor o acesso apaga o TOTP e encerra tudo na hora. |
| V2.8.7 | Biometria só como segundo fator | Não se aplica | — | Não usa biometria. |
| V2.9.1 | Chave do dispositivo guardada com segurança | Parcial | [_fsutil.py](../../packages/audidash-core/src/audidash_core/client/_fsutil.py) `0o700` | Arquivo restrito ao dono, sem TPM. |
| V2.9.2 | Desafio criptográfico único | Atende | [Caddyfile](../../deploy/Caddyfile) `require_and_verify` | Feito pelo TLS. |
| V2.9.3 | Algoritmos aprovados nos certificados | Atende | [identity.py](../../packages/audidash-core/src/audidash_core/client/identity.py) `SECP384R1`<br>[ca.py](../../packages/audidash-server/src/audidash_server/ca.py) `SECP384R1` |  |
| V2.10.1 | Serviços sem credenciais imutáveis | Parcial | [secrets_files.py](../../packages/audidash-server/src/audidash_server/secrets_files.py) | Geradas por instalação, mas fixas até alguém trocar. |
| V2.10.2 | Sem credencial padrão de serviço | Atende | [test_secrets_dir.py](../../packages/audidash-server/tests/test_secrets_dir.py) `test_init_secrets_creates_each_secret_once` |  |
| V2.10.3 | Senhas de serviço protegidas em disco | Parcial | [secrets_files.py](../../packages/audidash-server/src/audidash_server/secrets_files.py) `0o400` | Arquivos só do dono, mas em texto puro: quem copiar o disco consegue ler. |
| V2.10.4 | Nenhum segredo no código | Atende | [gitleaks.yml](../../.github/workflows/gitleaks.yml)<br>[.gitleaks.toml](../../.gitleaks.toml) |  |

## V3. Sessão

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V3.1.1 | Token de sessão nunca na URL | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `SESSION_COOKIE` |  |
| V3.2.1 | Sessão nova a cada login | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_login_rotates_session_token` |  |
| V3.2.2 | Entropia do token de sessão | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `secrets.token_urlsafe(32)` | 256 bits. |
| V3.2.3 | Token só em cookie protegido | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_login_happy_path_sets_exact_cookie` |  |
| V3.2.4 | Token gerado com algoritmo aprovado | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `secrets.token_urlsafe(32)` |  |
| V3.3.1 | Sair encerra a sessão em todo lugar | Parcial | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_logout_requires_csrf_and_deletes_session`<br>[test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_pages_are_never_cached_but_static_files_are` | Aqui sim, inclusive no botão voltar; a sessão no provedor de SSO continua aberta. |
| V3.3.2 | Novo login periódico | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_idle_timeout_30_minutes`<br>[test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_absolute_timeout_12_hours` |  |
| V3.3.3 | Encerrar outras sessões ao trocar a senha | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_changing_the_password_ends_every_other_access` | Encerra sempre, inclusive os tokens da API. |
| V3.3.4 | Ver e encerrar as próprias sessões | Atende | [test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_sessions_are_listed_and_can_be_ended`<br>[test_my_account.py](../../packages/audidash-server/tests/test_my_account.py) `test_ending_all_others_keeps_only_this_one` | Pede a senha; contas SSO, que não têm senha no servidor, não a informam de novo. |
| V3.4.1 | Cookie Secure | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `Secure` |  |
| V3.4.2 | Cookie HttpOnly | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `COOKIE_ATTRS` |  |
| V3.4.3 | Cookie SameSite | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `SameSite=Strict` |  |
| V3.4.4 | Prefixo __Host- | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `__Host-audidash_session` |  |
| V3.4.5 | Atributo Path do cookie | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `Path=/` | O prefixo __Host- exige Path=/ e prende o cookie a este host. |
| V3.5.1 | Revogar tokens OAuth de terceiros | Não se aplica | — | O login SSO não guarda tokens do provedor. |
| V3.5.2 | Tokens de sessão em vez de chaves fixas | Atende | [auth_token.py](../../packages/audidash-server/src/audidash_server/api/auth_token.py) |  |
| V3.5.3 | Proteção de tokens sem estado | Não se aplica | — | Os tokens são aleatórios e conferidos no banco. |
| V3.7.1 | Confirmação extra em operações sensíveis | Atende | [test_critical_actions.py](../../packages/audidash-server/tests/test_critical_actions.py) `test_a_critical_action_asks_for_the_code_when_the_last_one_is_old`<br>[test_sso.py](../../packages/audidash-server/tests/test_sso.py) `test_an_sso_user_confirms_by_signing_in_again_at_the_provider` | Vale por 5 minutos. |

## V4. Controle de acesso

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V4.1.1 | Regras de acesso aplicadas no servidor | Atende | [test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_viewer_post_admin_route_forbidden_even_with_csrf` |  |
| V4.1.2 | Atributos de acesso fora do alcance do usuário | Atende | [test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_cannot_change_own_role_or_disable_self`<br>[test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_forged_proxy_headers_rejected` |  |
| V4.1.3 | Privilégio mínimo | Atende | [test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_role_matrix` |  |
| V4.1.5 | Falha de forma segura | Atende | [test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_role_routes_require_authentication`<br>[test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_disabled_user_session_rejected` |  |
| V4.2.1 | Referência direta a objetos (IDOR) | Atende | [test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_user_unknown_id_404`<br>[test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_role_matrix` | Não há dados por dono: a leitura é comum a todos e a escrita é por perfil. |
| V4.2.2 | Proteção contra CSRF | Atende | [test_rbac.py](../../packages/audidash-server/tests/test_rbac.py) `test_admin_route_requires_csrf`<br>[test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_login_requires_login_csrf` |  |
| V4.3.1 | Segundo fator na administração | Parcial | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_first_login_requires_totp_setup` | Obrigatório nas contas locais. No SSO depende do provedor, e o servidor não confere se ele foi usado. |
| V4.3.2 | Sem listagem de diretórios | Atende | [app.py](../../packages/audidash-server/src/audidash_server/app.py) `StaticFiles(directory=STATIC_DIR)` |  |
| V4.3.3 | Autorização adicional ou separação de funções | Parcial | [models.py](../../packages/audidash-server/src/audidash_server/models.py) `class Role` | Há três perfis; falta pedir o segundo fator de novo em ações críticas. |

## V5. Validação, sanitização e codificação

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V5.1.1 | Poluição de parâmetros HTTP | Atende | [forms.py](../../packages/audidash-server/src/audidash_server/web/forms.py)<br>[ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `extra="forbid"` |  |
| V5.1.2 | Atribuição em massa | Atende | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `extra="forbid"`<br>[auth_token.py](../../packages/audidash-server/src/audidash_server/api/auth_token.py) `extra="forbid"` |  |
| V5.1.3 | Validação por lista permitida | Atende | [device_queries.py](../../packages/audidash-server/src/audidash_server/web/device_queries.py) `DEVICE_NAME`<br>[passwords.py](../../packages/audidash-server/src/audidash_server/auth/passwords.py) `USERNAME_RE`<br>[test_nul_hardening.py](../../packages/audidash-server/tests/test_nul_hardening.py) |  |
| V5.1.4 | Dados estruturados com esquema | Atende | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `class IngestRequest`<br>[findings.py](../../packages/audidash-core/src/audidash_core/findings.py) |  |
| V5.1.5 | Redirecionamentos fixos | Atende | [routes.py](../../packages/audidash-server/src/audidash_server/auth/routes.py) `def _see_other` | Nenhum destino vem da requisição. |
| V5.2.1 | Sanitização de HTML de editores | Não se aplica | — | Não aceita HTML. |
| V5.2.2 | Texto livre com limites e limpeza | Atende | [sanitizer.py](../../packages/audidash-core/src/audidash_core/sanitizer.py) `def strip_controls`<br>[test_fuzz_server.py](../../packages/audidash-server/tests/test_fuzz_server.py) |  |
| V5.2.3 | Injeção em e-mail | Atende | [test_alerts_smtp.py](../../packages/audidash-server/tests/test_alerts_smtp.py) `test_bad_recipients_are_refused` |  |
| V5.2.4 | Sem execução dinâmica de código | Atende | [code-scanning.yml](../../.github/workflows/code-scanning.yml) `p/owasp-top-ten`<br>[base.html](../../packages/audidash-server/src/audidash_server/templates/base.html) `allowEval` |  |
| V5.2.5 | Injeção de template | Atende | [app.py](../../packages/audidash-server/src/audidash_server/app.py) `autoescape=True` | Os modelos são arquivos do pacote; dados nunca viram modelo. |
| V5.2.6 | SSRF | Atende | [test_alerts_webhook.py](../../packages/audidash-server/tests/test_alerts_webhook.py) `test_private_destinations_are_refused_by_default`<br>[test_alerts_webhook.py](../../packages/audidash-server/tests/test_alerts_webhook.py) `test_redirects_are_not_followed` |  |
| V5.2.7 | SVG enviado por usuários | Não se aplica | — | O único SVG é o QR code gerado pelo servidor. |
| V5.2.8 | Markdown, CSS ou BBCode de usuários | Não se aplica | — | Todo texto é exibido como texto puro. |
| V5.3.1 | Codificação adequada ao contexto | Atende | [app.py](../../packages/audidash-server/src/audidash_server/app.py) `autoescape=True`<br>[test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_runs_escape_plugin_and_asset` |  |
| V5.3.2 | Unicode preservado | Atende | [test_fuzz_server.py](../../packages/audidash-server/tests/test_fuzz_server.py) `test_a_well_formed_run_with_hostile_text_never_answers_500` |  |
| V5.3.3 | XSS | Atende | [test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_users_escape_username`<br>[test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_devices_escape_names`<br>[security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `script-src 'self'` |  |
| V5.3.4 | Consultas parametrizadas | Atende | [test_findings_web.py](../../packages/audidash-server/tests/test_findings_web.py) `test_filters_are_never_part_of_the_sql`<br>[finding_queries.py](../../packages/audidash-server/src/audidash_server/web/finding_queries.py) | Só SQLAlchemy, sem SQL montado com texto. |
| V5.3.5 | Codificação onde não há parâmetros | Atende | [finding_queries.py](../../packages/audidash-server/src/audidash_server/web/finding_queries.py) | Não há SQL sem parâmetros. |
| V5.3.6 | Injeção de JSON | Atende | [base.html](../../packages/audidash-server/src/audidash_server/templates/base.html) `allowScriptTags`<br>[test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_audit_page_newest_first_with_escaped_json` |  |
| V5.3.7 | Injeção LDAP | Não se aplica | — | Não usa LDAP. |
| V5.3.8 | Injeção de comando | Atende | [proc.py](../../packages/audidash-core/src/audidash_core/proc.py)<br>[code-scanning.yml](../../.github/workflows/code-scanning.yml) `semgrep` | Comandos sempre em lista de argumentos, sem shell. |
| V5.3.9 | Inclusão de arquivos | Atende | [manifest.py](../../packages/audidash-core/src/audidash_core/manifest.py) `_resolve_inside` |  |
| V5.3.10 | Injeção em XPath ou XML | Atende | [aws.py](../../packages/audidash-sdk/src/audidash_sdk/aws.py) | XML só é lido, com caminhos fixos. |
| V5.4.1 | Memória segura | Atende | [pyproject.toml](../../pyproject.toml) | Python; o código nativo vem de bibliotecas mantidas e verificadas. |
| V5.4.2 | Formatos de texto constantes | Atende | [pyproject.toml](../../pyproject.toml) `"S"` |  |
| V5.4.3 | Limites de números inteiros | Atende | [paging.py](../../packages/audidash-server/src/audidash_server/web/paging.py)<br>[settings.py](../../packages/audidash-server/src/audidash_server/settings.py) |  |
| V5.5.1 | Integridade de objetos serializados | Atende | [catalog.py](../../packages/audidash-core/src/audidash_core/catalog.py)<br>[totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) `def setup_fernet` | Catálogo assinado e tokens cifrados com autenticação. |
| V5.5.2 | Leitor de XML restrito | Parcial | [aws.py](../../packages/audidash-sdk/src/audidash_sdk/aws.py)<br>[http.py](../../packages/audidash-sdk/src/audidash_sdk/http.py) | Lê XML das APIs da AWS, por TLS, com o leitor padrão do Python, que não busca entidades externas; falta recusar DTD de forma explícita. |
| V5.5.3 | Desserialização segura | Atende | [manifest.py](../../packages/audidash-core/src/audidash_core/manifest.py) `yaml.safe_load`<br>[test_fuzz.py](../../packages/audidash-core/tests/test_fuzz.py) |  |
| V5.5.4 | JSON sem eval no navegador | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `script-src 'self'`<br>[base.html](../../packages/audidash-server/src/audidash_server/templates/base.html) `allowEval` |  |

## V6. Criptografia em repouso

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V6.1.1 | Dados pessoais cifrados em repouso | Parcial | [sanitizer.py](../../packages/audidash-core/src/audidash_core/sanitizer.py)<br>[ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `def redacted` | CPF, e-mail e telefone são mascarados antes de gravar; o restante do banco depende da cifragem do disco. |
| V6.1.2 | Dados de saúde | Não se aplica | — | Não trata dados de saúde. |
| V6.1.3 | Dados financeiros | Não se aplica | — | Não trata dados financeiros. |
| V6.2.1 | Criptografia falha com segurança | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py)<br>[test_ca.py](../../packages/audidash-server/tests/test_ca.py) `test_ca_wrong_passphrase_fails` |  |
| V6.2.2 | Algoritmos e bibliotecas consagrados | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) `Fernet`<br>[ca.py](../../packages/audidash-server/src/audidash_server/ca.py) |  |
| V6.2.3 | Vetores e modos configurados corretamente | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) `HKDF` | Fernet: AES-CBC com HMAC e vetor aleatório. |
| V6.2.4 | Algoritmos substituíveis | Parcial | [test_ca.py](../../packages/audidash-server/tests/test_ca.py) `test_sign_csr_accepts_p384_and_p256` | As chaves dos dispositivos já migraram uma vez; o banco já pode ser recifrado com outra chave, mas a cifra não tem versão. |
| V6.2.5 | Sem algoritmos fracos | Atende | [code-scanning.yml](../../.github/workflows/code-scanning.yml) `p/owasp-top-ten` | SHA-1 só no TOTP, como manda o padrão. |
| V6.2.6 | Vetores nunca repetidos | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) `Fernet` |  |
| V6.3.1 | Números aleatórios seguros | Atende | [sessions.py](../../packages/audidash-server/src/audidash_server/auth/sessions.py) `import secrets`<br>[secrets_files.py](../../packages/audidash-server/src/audidash_server/secrets_files.py) `import secrets` |  |
| V6.3.2 | GUID v4 seguro | Atende | [enrollment.py](../../packages/audidash-server/src/audidash_server/services/enrollment.py) `uuid.uuid4()` |  |
| V6.4.1 | Gestão de segredos | Parcial | [secrets_files.py](../../packages/audidash-server/src/audidash_server/secrets_files.py)<br>[docker-compose.yml](../../deploy/install/docker-compose.yml) `db_secret` | Criação e acesso controlados por serviço; sem cofre com trilha de acesso. |
| V6.4.2 | Chaves isoladas da aplicação | Falta | — | As chaves são usadas na memória do processo; não há HSM nem serviço de assinatura separado. |

## V7. Erros e logs

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V7.1.1 | Credenciais fora dos logs | Atende | [test_no_leaks.py](../../packages/audidash-server/tests/test_no_leaks.py)<br>[test_audit.py](../../packages/audidash-server/tests/test_audit.py) `test_secretish_detail_keys_rejected` |  |
| V7.1.2 | Dados pessoais fora dos logs | Atende | [test_no_leaks.py](../../packages/audidash-server/tests/test_no_leaks.py) | A auditoria guarda usuário e endereço IP, por segurança. |
| V7.1.3 | Eventos de segurança registrados | Parcial | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_a_refused_page_is_audited`<br>[test_audit.py](../../packages/audidash-server/tests/test_audit.py) `test_login_success_audited` | Logins e recusas por perfil sim; falhas de CSRF, de certificado ou token da API e de validação não. |
| V7.1.4 | Registro com dados para investigar | Atende | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_sign_in_attempts_record_where_they_came_from`<br>[audit.py](../../packages/audidash-server/src/audidash_server/audit.py) |  |
| V7.2.1 | Decisões de autenticação registradas | Parcial | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_every_failure_path_does_the_same_db_write` | Logins sim; certificado ou token da API recusado, limite de tentativas e cadastro do TOTP não. |
| V7.2.2 | Acessos negados registrados | Parcial | [denied.py](../../packages/audidash-server/src/audidash_server/auth/denied.py)<br>[test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_a_refused_api_call_is_audited` | Recusas por perfil, uma por usuário e rota a cada 15 minutos; falhas de CSRF e de token não. |
| V7.3.1 | Injeção em logs | Atende | [test_audit.py](../../packages/audidash-server/tests/test_audit.py) `test_audit_username_sanitized_and_bounded` |  |
| V7.3.3 | Logs protegidos contra alteração | Atende | [test_audit_seal.py](../../packages/audidash-server/tests/test_audit_seal.py) `test_rebuilding_every_hash_no_longer_hides_a_change`<br>[test_audit_seal.py](../../packages/audidash-server/tests/test_audit_seal.py) `test_a_log_cut_at_the_end_is_noticed` | Selo com chave fora do banco e âncora em arquivo; o que for cortado depois da última âncora diária ainda não aparece. |
| V7.3.4 | Horário em UTC | Atende | [clock.py](../../packages/audidash-server/src/audidash_server/clock.py) |  |
| V7.4.1 | Erros genéricos para o usuário | Atende | [test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_security_headers_on_unhandled_500`<br>[errors.py](../../packages/audidash-server/src/audidash_server/api/errors.py) `def sanitized_errors` |  |
| V7.4.2 | Tratamento de exceções | Atende | [errors.py](../../packages/audidash-server/src/audidash_server/api/errors.py)<br>[test_fuzz_server.py](../../packages/audidash-server/tests/test_fuzz_server.py) |  |
| V7.4.3 | Tratamento de último recurso | Atende | [test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_security_headers_on_unhandled_500` |  |

## V8. Proteção de dados

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V8.1.1 | Sem cache em componentes do servidor | Atende | [Caddyfile](../../deploy/Caddyfile) `reverse_proxy` | O proxy não guarda respostas. |
| V8.1.2 | Cópias temporárias protegidas | Atende | [docker-compose.yml](../../deploy/install/docker-compose.yml) `read_only: true` | Só tmpfs, apagado com o contêiner. |
| V8.1.3 | Poucos parâmetros por requisição | Atende | [forms.py](../../packages/audidash-server/src/audidash_server/web/forms.py) |  |
| V8.1.4 | Detecção de volume anormal | Parcial | [ratelimit.py](../../packages/audidash-server/src/audidash_server/auth/ratelimit.py) | Só nos logins e códigos; sem alerta. |
| V8.2.1 | Páginas sem cache no navegador | Atende | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_pages_are_never_cached_but_static_files_are` |  |
| V8.2.2 | Nada sensível no armazenamento do navegador | Atende | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_htmx_never_keeps_pages_in_local_storage` | Só a escolha do tema. |
| V8.2.3 | Dados apagados ao sair | Parcial | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_logout_asks_the_browser_to_drop_cached_pages` | Ao sair, sim. Quando a sessão vence sozinha, a página aberta continua na tela. |
| V8.3.1 | Nada sensível na URL | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `no-referrer`<br>[denied.py](../../packages/audidash-server/src/audidash_server/auth/denied.py) |  |
| V8.3.2 | Remover ou exportar os próprios dados | Atende | [own_data.py](../../packages/audidash-server/src/audidash_server/services/own_data.py)<br>[removal.py](../../packages/audidash-server/src/audidash_server/auth/removal.py)<br>[test_privacy.py](../../packages/audidash-server/tests/test_privacy.py) `test_the_own_data_is_downloaded_without_secrets_or_other_people`<br>[test_privacy.py](../../packages/audidash-server/tests/test_privacy.py) `test_removing_an_account_erases_who_it_was` | A pessoa baixa os próprios dados; quem remove a conta é o administrador. A auditoria mantém o nome antigo. |
| V8.3.3 | Aviso claro sobre o uso de dados pessoais | Atende | [privacy.html](../../packages/audidash-server/src/audidash_server/templates/privacy.html)<br>[test_privacy.py](../../packages/audidash-server/tests/test_privacy.py) `test_the_privacy_notice_is_open_and_linked_from_every_page` |  |
| V8.3.4 | Dados sensíveis mapeados e com política | Atende | [lgpd.md](../../docs/compliance/lgpd.md)<br>[threat-model.md](../../docs/security/threat-model.md) `Dados e classificação` |  |
| V8.3.5 | Leitura de dados sensíveis registrada | Atende | [denied.py](../../packages/audidash-server/src/audidash_server/auth/denied.py) `record_view`<br>[test_watch.py](../../packages/audidash-server/tests/test_watch.py) `test_opening_a_finding_is_on_record_once_in_a_while` | Um registro por pessoa e achado a cada 12 horas; a lista de achados, que não mostra a evidência, não é registrada. |
| V8.3.6 | Memória sobrescrita após o uso | Falta | — | O Python não garante apagar segredos da memória. |
| V8.3.7 | Cifragem com integridade | Atende | [totp.py](../../packages/audidash-server/src/audidash_server/auth/totp.py) `Fernet`<br>[test_alerts_web.py](../../packages/audidash-server/tests/test_alerts_web.py) `test_a_channel_is_stored_encrypted_and_shown_masked` |  |
| V8.3.8 | Dados antigos apagados automaticamente | Atende | [maintenance.py](../../packages/audidash-server/src/audidash_server/services/maintenance.py)<br>[test_maintenance.py](../../packages/audidash-server/tests/test_maintenance.py) `test_old_data_leaves_once_a_day` | Uma vez por dia, dentro do servidor; a auditoria é mantida. |

## V9. Comunicação

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V9.1.1 | TLS em todas as conexões de clientes | Atende | [Caddyfile](../../deploy/Caddyfile)<br>[security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `Strict-Transport-Security` |  |
| V9.1.2 | Só cifras fortes, conferidas com ferramenta | Atende | [code-scanning.yml](../../.github/workflows/code-scanning.yml) `testssl` |  |
| V9.1.3 | TLS 1.2 e 1.3 | Atende | [code-scanning.yml](../../.github/workflows/code-scanning.yml) `testssl` |  |
| V9.2.1 | Certificados confiáveis e fixados | Atende | [ca.py](../../packages/audidash-server/src/audidash_server/ca.py)<br>[test_alerts_webhook.py](../../packages/audidash-server/tests/test_alerts_webhook.py) `test_an_untrusted_certificate_is_refused` |  |
| V9.2.2 | TLS também nas conexões internas | Parcial | [docker-compose.yml](../../deploy/install/docker-compose.yml) `internal: true` | Entre servidor e banco, e entre proxy e servidor, a rede interna do Docker não usa TLS. |
| V9.2.3 | Conexões externas autenticadas | Atende | [test_alerts_smtp.py](../../packages/audidash-server/tests/test_alerts_smtp.py) `test_implicit_tls_uses_smtp_ssl_with_a_verifying_context`<br>[oidc.py](../../packages/audidash-server/src/audidash_server/auth/oidc.py) |  |
| V9.2.4 | Revogação de certificados (OCSP) | Falta | [dast-allowlist.toml](../../security/dast-allowlist.toml) `cert_revocation` | A CA privada não publica CRL nem OCSP; dispositivos revogados são recusados pelo próprio servidor. |

## V10. Código malicioso

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V10.2.1 | Sem coleta de dados escondida | Atende | [SECURITY.md](../../SECURITY.md)<br>[dep_audit.py](../../tools/dep_audit.py) | Nenhuma telemetria. |
| V10.2.2 | Sem permissões desnecessárias | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `camera=()` |  |
| V10.3.1 | Atualização automática assinada | Não se aplica | — | Não há atualização automática. |
| V10.3.2 | Integridade do código executado | Atende | [catalog.py](../../packages/audidash-core/src/audidash_core/catalog.py)<br>[test_catalog.py](../../packages/audidash-core/tests/test_catalog.py) | Cada plugin é conferido por hash e assinatura antes de rodar. |
| V10.3.3 | Tomada de subdomínio | Não se aplica | — | O projeto não usa domínio próprio. |

## V11. Lógica de negócio

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V11.1.1 | Etapas em sequência | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_setup_token_for_another_user_rejected`<br>[test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_pending_session_cannot_logout` |  |
| V11.1.2 | Etapas em tempo humano | Falta | — | Não há verificação de velocidade das ações. |
| V11.1.3 | Limites por usuário nas ações | Parcial | [ratelimit.py](../../packages/audidash-server/src/audidash_server/auth/ratelimit.py) | Só na autenticação, e por endereço IP. |
| V11.1.4 | Proteção contra automação e excesso | Parcial | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `MAX_BODY_BYTES`<br>[paging.py](../../packages/audidash-server/src/audidash_server/web/paging.py) `PAGE_SIZE` | Tamanho e páginas limitados; não há limite de envios por dispositivo. |
| V11.1.5 | Limites de negócio contra riscos conhecidos | Atende | [test_admin_web.py](../../packages/audidash-server/tests/test_admin_web.py) `test_last_active_admin_guard` |  |
| V11.1.6 | Condições de corrida | Atende | [test_auth.py](../../packages/audidash-server/tests/test_auth.py) `test_concurrent_enrolment_completion_is_not_a_500`<br>[first_admin.py](../../packages/audidash-server/src/audidash_server/auth/first_admin.py) `pg_advisory_xact_lock` |  |
| V11.1.7 | Monitorar atividade incomum | Atende | [watch.py](../../packages/audidash-server/src/audidash_server/services/watch.py)<br>[test_watch.py](../../packages/audidash-server/tests/test_watch.py) `test_an_attack_is_told_once_without_names_or_addresses` | Senhas e códigos errados, acessos negados, contas bloqueadas e auditoria adulterada. |
| V11.1.8 | Alerta de ataque ou atividade incomum | Parcial | [watch.py](../../packages/audidash-server/src/audidash_server/services/watch.py)<br>[test_watch.py](../../packages/audidash-server/tests/test_watch.py) `test_a_locked_account_is_told_without_saying_which`<br>[test_watch.py](../../packages/audidash-server/tests/test_watch.py) `test_a_broken_audit_log_is_told_once_a_day` | Vai para os canais configurados. Os limites (quantas falhas em 15 minutos) são fixos. |

## V12. Arquivos e recursos

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V12.1.1 | Tamanho máximo de envio | Atende | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `MAX_BODY_BYTES` | 5 MB. |
| V12.1.2 | Arquivos compactados | Não se aplica | — | O servidor não recebe arquivos. |
| V12.1.3 | Cota de arquivos por usuário | Não se aplica | — | O servidor não recebe arquivos. |
| V12.2.1 | Tipo de arquivo conferido pelo conteúdo | Não se aplica | — | O servidor não recebe arquivos. |
| V12.3.1 | Travessia de diretório | Atende | [manifest.py](../../packages/audidash-core/src/audidash_core/manifest.py) `_resolve_inside` |  |
| V12.3.2 | Nomes de arquivo não expõem arquivos locais | Atende | [manifest.py](../../packages/audidash-core/src/audidash_core/manifest.py) `_resolve_inside` |  |
| V12.3.3 | Inclusão de arquivos remotos | Não se aplica | — | Nenhum arquivo é buscado a partir de nomes enviados. |
| V12.3.4 | Download refletido (RFD) | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `nosniff` | Nenhum nome de arquivo vem da requisição. |
| V12.3.5 | Metadados de arquivo fora de comandos | Atende | [proc.py](../../packages/audidash-core/src/audidash_core/proc.py) |  |
| V12.3.6 | Sem código de fontes não verificadas | Atende | [VENDORED.md](../../packages/audidash-server/src/audidash_server/static/VENDORED.md)<br>[dependency-policy.toml](../../security/dependency-policy.toml) |  |
| V12.4.1 | Arquivos recebidos fora da raiz web | Não se aplica | — | O servidor não recebe arquivos. |
| V12.4.2 | Antivírus em arquivos recebidos | Não se aplica | — | O servidor não recebe arquivos. |
| V12.5.1 | Só arquivos esperados são servidos | Atende | [app.py](../../packages/audidash-server/src/audidash_server/app.py) `StaticFiles(directory=STATIC_DIR)` |  |
| V12.5.2 | Arquivos enviados nunca executados | Não se aplica | — | O servidor não recebe arquivos. |
| V12.6.1 | Lista de destinos permitidos para o servidor | Parcial | [test_alerts_webhook.py](../../packages/audidash-server/tests/test_alerts_webhook.py) `test_only_plain_https_urls_are_accepted` | Webhooks: só HTTPS e nunca rede interna, mas qualquer endereço público é aceito. |

## V13. API

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V13.1.1 | Mesma leitura de URLs em todo o sistema | Atende | [settings.py](../../packages/audidash-server/src/audidash_server/settings.py) `urlsplit` |  |
| V13.1.3 | Nada sensível nas URLs da API | Atende | [deps.py](../../packages/audidash-server/src/audidash_server/api/deps.py) `bearer` |  |
| V13.1.4 | Autorização na rota e no recurso | Parcial | [deps.py](../../packages/audidash-server/src/audidash_server/api/deps.py) `def require_api_role` | Só na rota, por perfil. |
| V13.1.5 | Tipo de conteúdo inesperado recusado | Parcial | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_uploads_must_be_json` | O envio de execuções responde 415; as outras rotas respondem 422. |
| V13.2.1 | Métodos HTTP adequados ao usuário | Atende | [test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_create_asset_viewer_forbidden` |  |
| V13.2.2 | Esquema JSON validado | Atende | [ingest.py](../../packages/audidash-server/src/audidash_server/api/ingest.py) `class IngestRequest` |  |
| V13.2.3 | CSRF na API | Atende | [test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_api_ignores_session_cookie` |  |
| V13.2.5 | Content-Type conferido | Parcial | [test_client_side_data.py](../../packages/audidash-server/tests/test_client_side_data.py) `test_uploads_must_be_json` | Explícito no envio de execuções; nas outras rotas, pelo framework. |
| V13.2.6 | Mensagens íntegras em trânsito | Atende | [Caddyfile](../../deploy/Caddyfile) `require_and_verify` | TLS mútuo. |
| V13.3.1 | Esquema XSD | Não se aplica | — | Não há serviço SOAP. |
| V13.3.2 | Assinatura WS-Security | Não se aplica | — | Não há serviço SOAP. |
| V13.4.1 | Limites de GraphQL | Não se aplica | — | Não usa GraphQL. |
| V13.4.2 | Autorização em GraphQL | Não se aplica | — | Não usa GraphQL. |

## V14. Configuração

| Item | Tópico | Situação | Evidência | Nota |
|---|---|---|---|---|
| V14.1.1 | Build e implantação repetíveis | Atende | [release.yml](../../.github/workflows/release.yml)<br>[uv.lock](../../uv.lock) |  |
| V14.1.2 | Proteções do compilador | Não se aplica | — | O projeto não compila código nativo próprio. |
| V14.1.3 | Servidor endurecido | Atende | [docker-compose.yml](../../deploy/install/docker-compose.yml) `no-new-privileges`<br>[test_install_compose.py](../../deploy/tests/test_install_compose.py) |  |
| V14.1.4 | Reimplantação e restauração | Atende | [docker-compose.yml](../../deploy/install/docker-compose.yml)<br>[install.md](../../docs/install.md)<br>[backup.md](../../docs/backup.md) | O CI faz backup, apaga tudo e restaura com os comandos do guia. |
| V14.2.1 | Componentes atualizados | Atende | [dependabot.yml](../../.github/dependabot.yml)<br>[supply-chain.yml](../../.github/workflows/supply-chain.yml) |  |
| V14.2.2 | Sem recursos desnecessários | Atende | [test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_docs_disabled_in_production` |  |
| V14.2.3 | Integridade de recursos de CDN | Não se aplica | — | Nada vem de CDN. |
| V14.2.4 | Componentes de repositórios confiáveis | Atende | [dep_audit.py](../../tools/dep_audit.py) `packages not from PyPI`<br>[dependency-policy.toml](../../security/dependency-policy.toml) |  |
| V14.2.5 | Inventário de componentes (SBOM) | Atende | [release.yml](../../.github/workflows/release.yml) `sbom-python.cdx.json` | Anexado a partir da próxima release. |
| V14.2.6 | Bibliotecas de terceiros isoladas | Atende | [linux.py](../../packages/audidash-core/src/audidash_core/sandbox/linux.py)<br>[windows.py](../../packages/audidash-core/src/audidash_core/sandbox/windows.py) | Os plugins rodam em sandbox. |
| V14.3.2 | Modo de depuração desligado | Atende | [test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_docs_disabled_in_production`<br>[test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_create_app_fails_fast_in_production_without_secrets` |  |
| V14.3.3 | Versões não expostas | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `del headers["server"]`<br>[Caddyfile](../../deploy/Caddyfile) `header -Server` |  |
| V14.4.1 | Content-Type correto | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `nosniff` |  |
| V14.4.2 | API com Content-Disposition | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `API_DISPOSITION`<br>[test_watch.py](../../packages/audidash-server/tests/test_watch.py) `test_api_answers_are_never_shown_as_a_page` |  |
| V14.4.3 | Content Security Policy | Atende | [test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_security_headers` |  |
| V14.4.4 | nosniff em toda resposta | Atende | [test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_security_headers_on_404` |  |
| V14.4.5 | HSTS | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `max-age=31536000`<br>[test_headers.py](../../packages/audidash-server/tests/test_headers.py) `test_security_headers` |  |
| V14.4.6 | Referrer-Policy | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `no-referrer` |  |
| V14.4.7 | Página não pode ser embutida | Atende | [security_headers.py](../../packages/audidash-server/src/audidash_server/security_headers.py) `frame-ancestors 'none'` |  |
| V14.5.1 | Só os métodos HTTP em uso | Parcial | [app.py](../../packages/audidash-server/src/audidash_server/app.py) | Métodos não usados recebem 405, sem registro na auditoria. |
| V14.5.2 | Origin não decide acesso | Atende | [csrf.py](../../packages/audidash-server/src/audidash_server/auth/csrf.py) |  |
| V14.5.3 | CORS restrito | Atende | [app.py](../../packages/audidash-server/src/audidash_server/app.py) | CORS não é habilitado. |
| V14.5.4 | Cabeçalhos do proxy autenticados | Atende | [test_enroll.py](../../packages/audidash-server/tests/test_enroll.py) `test_forged_proxy_headers_rejected` |  |
