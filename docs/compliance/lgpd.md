# Alinhamento com a LGPD (Lei nº 13.709/2018)

> **EN note:** Mapping of implemented/planned project controls to Brazil's LGPD (general data
> protection law). It is a design *alignment*, **not legal advice and not a certification**.

**Alinhamento, não certificação.** Este documento não é parecer jurídico. Quem opera a
ferramenta em uma organização continua sendo o responsável (controlador/operador) pelo
tratamento de dados pessoais.

| Dispositivo | Princípio / exigência | Como o projeto se alinha | Status | Onde no código |
|---|---|---|---|---|
| Art. 6º, I (finalidade) | Propósitos legítimos e específicos | Ferramenta de auditoria de segurança; aviso de uso ético e autorizado em README e SECURITY | implemented | `README.md`, `SECURITY.md` |
| Art. 6º, III (necessidade / minimização) | Limitar ao mínimo necessário | Sanitização na origem mascara dados pessoais e segredos nos achados; evidência truncada em 2000 caracteres | implemented | `packages/audidash-core/src/audidash_core/sanitizer.py` |
| Art. 6º, III (necessidade), execução remota | Coletar e tratar só o necessário, e manter credenciais locais | As credenciais de login ficam só no chaveiro do sistema da máquina do analista e nunca são enviadas ao servidor nem entregues ao plugin (só os nomes listados no manifesto). Achados de contas trazem apenas nomes de usuário: nenhum plugin da onda 1 emite hashes de senha (o plugin de contas lê o campo de senha só para detectar campos vazios). O sanitizador também se aplica às saídas remotas | implemented | `packages/audidash-core/src/audidash_core/credentials.py`, `packages/audidash-core/src/audidash_core/manifest.py`, `plugins/linux-accounts-sudoers/`, `packages/audidash-core/src/audidash_core/sanitizer.py` |
| Art. 6º, VII (segurança) | Medidas técnicas para proteger dados | Execução isolada de plugins, verificação de integridade (SHA-256), catálogo assinado (Ed25519), limites de tempo e saída | implemented | `proc.py`, `runner.py`, `manifest.py`, `catalog.py` |
| Art. 6º, VIII (prevenção) | Prevenir danos | Mascaramento antes de armazenar/exibir; plugins não confiáveis pedem confirmação; CI com SAST e varredura de segredos | implemented | `sanitizer.py`, `.github/workflows/` |
| Art. 46 (medidas de segurança) | Proteção contra acessos não autorizados e situações acidentais ou ilícitas | Sanitização na origem; autenticação forte (Argon2id + TOTP obrigatório), RBAC, mTLS entre dispositivos e servidor, CA interna com chave cifrada, rede interna, trilha de auditoria; gestão de dependências (`pip-audit`, Dependabot) | implemented | ver [mapeamento ISO 27001](iso27001-mapping.md): 5.15, 5.17, 8.2, 8.3, 8.5, 8.8, 8.9, 8.11, 8.15, 8.20, 8.24. Execução remota: TOFU de chave SSH, WinRM só HTTPS e credenciais só no chaveiro local |
| Art. 37 (registro das operações) | Manter registro das operações de tratamento | Trilha de auditoria no servidor, encadeada por hash e verificável (`audit verify`), com visualizador no dashboard | implemented | `packages/audidash-server/src/audidash_server/audit.py`, `packages/audidash-server/src/audidash_server/web/routes_audit.py` |
| Art. 15 e 16 (término do tratamento) | Eliminar dados após o fim da finalidade | Retenção configurável (`AUDIDASH_RETENTION_DAYS`, padrão 365 dias); o servidor remove execuções, achados, alertas e acessos vencidos uma vez por dia (ou `audidash-server purge`). O que **não** é apagado está em "O que fica guardado", abaixo | implemented | `packages/audidash-server/src/audidash_server/services/retention.py`, `packages/audidash-server/src/audidash_server/cli.py` (`purge`) |
| Art. 9º (informação ao titular) | Dizer de forma clara o que é tratado, para quê e por quanto tempo | Página **Privacidade**, aberta mesmo sem entrar no painel e com link em todas as telas | implemented | `packages/audidash-server/src/audidash_server/templates/privacy.html` |
| Art. 18 (direitos do titular) | Acesso, portabilidade, correção e eliminação | **Minha conta › Baixar os meus dados** gera um arquivo JSON. O administrador remove a conta em **Usuários**: nome, senha, autenticador, vínculo corporativo, IP e acessos são apagados | implemented | `packages/audidash-server/src/audidash_server/services/own_data.py`, `packages/audidash-server/src/audidash_server/auth/removal.py` |
| Art. 33 (transferência internacional) | Só nas hipóteses da lei | O programa não envia nada aos autores. Se a organização configurar alertas, o título dos achados e o nome do ativo vão para o serviço escolhido (Slack, Teams, Discord, webhook ou e-mail), que pode estar em outro país. Avaliar esse envio cabe à organização | partial | `packages/audidash-server/src/audidash_server/alerts/outbox.py` |
| Art. 48 (comunicação de incidentes) | Comunicar à ANPD e aos titulares incidente relevante | Processo/roteiro de incidente e relatório; é um processo organizacional, não código | planned | n/a |

## O que fica guardado

- **Registro de auditoria: não é apagado.** Ele traz nomes de usuário e endereços IP. Cada registro é
  encadeado ao anterior e selado, então apagar um invalidaria a prova dos outros. Por isso o nome antigo
  de uma conta removida continua nele. Se isso é adequado, e por quanto tempo, é uma avaliação da
  organização (art. 16, I, e art. 37).
- **Contas: até um administrador remover.** Desativar só impede o acesso.
- **Último acesso (horário e IP): até a conta ser removida.** Ele é mostrado à pessoa quando ela entra.
- **Dispositivos:** o nome dado ao computador continua depois de revogado e depois que a conta é removida.
  Evite pôr o nome da pessoa nele.
- **Login corporativo:** a remoção apaga também o vínculo com o provedor. Quem continuar em um grupo
  mapeado entra de novo, como uma conta nova: para impedir a entrada, tire a pessoa do grupo.
- **Backups:** mantêm o que já foi apagado no painel, inclusive contas removidas, e restaurar um traz tudo
  de volta. Defina por quanto tempo guardá-los (veja [backup](../backup.md)).
- **Arquivos exportados** (resultados, auditoria, dados de uma pessoa): ficam onde quem exportou salvou.

## Limitações

- O sanitizador é baseado em padrões (regex): pode não detectar todo dado pessoal ou segredo.
  Ele cobre `title`, `evidence`, `recommendation`, `references`, `item_key`, `warnings` e
  `stderr`; o `target` de cada achado é sempre substituído pelo alvo da execução (veja
  [`SECURITY.md`](../../SECURITY.md)).
- As credenciais de login de execução remota ficam na máquina do analista, protegidas pelo chaveiro
  do sistema operacional. A guarda dessa máquina e das contas usadas é responsabilidade da
  organização.
- Os achados podem conter dados sensíveis da infraestrutura auditada; trate-os conforme a
  política de segurança da sua organização.
- Veja também o [mapeamento ISO 27001/27002](iso27001-mapping.md).
