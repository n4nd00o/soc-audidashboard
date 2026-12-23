# Laboratório de testes

[English below](#test-lab)

Sobe, só na sua máquina, uma instalação de verdade do AudiDashboard e os serviços com que ela
conversa: Keycloak (login corporativo), Mailpit (caixa de e-mail) e um receptor de webhooks. É grátis,
não usa conta nenhuma e só escuta em `127.0.0.1`. Precisa do Docker aberto e do `uv`.

| Para | Rode na pasta do projeto |
|---|---|
| Subir (a primeira vez leva alguns minutos) | `uv run python -m lab up` |
| Conferir login, SSO e alertas sozinho | `uv run python -m lab check` |
| Ver endereços, os códigos do momento e onde estão as senhas | `uv run python -m lab status` |
| Apagar o laboratório, e só ele | `uv run python -m lab down` |

O navegador avisa que não conhece os certificados: eles são criados a cada laboratório. As senhas
também, e ficam em `lab/.state`, fora do Git. O painel abre em `panel.localhost`, para não mexer com a
sua sessão num AudiDashboard de verdade.

Não inscreva computadores reais nem use dados reais aqui: a caixa de e-mail não tem senha, e a senha
do administrador do Keycloak fica visível para quem usa o Docker nesta máquina.

**O que ele não prova:** Entra ID, Okta e Google de verdade, nem um servidor de e-mail da internet.

As pastas `ssh-target`, `tls-expired` e `web-noheaders` são os alvos inseguros da demonstração de
[deploy](../deploy/README.md).

## Test lab

Runs, on your machine only, a real AudiDashboard install and the services it talks to: Keycloak
(corporate sign-in), Mailpit (mailbox) and a webhook receiver. Free, no accounts, `127.0.0.1` only.
Needs Docker running and `uv`. Commands: `uv run python -m lab up`, `check`, `status` and `down`.
Passwords and certificates are made for each lab and stay in `lab/.state`, out of Git. Do not use real
computers or data in it: the mailbox has no password, and the Keycloak administrator's password can be
read by whoever uses Docker on this machine.

It does not prove the real Entra ID, Okta or Google, nor a mail server on the internet.
