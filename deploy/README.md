# Implantação / Deployment

- [Português (BR)](#português-br)
- [English](#english)

## Português (BR)

> **Só quer instalar?** Use o arquivo único `deploy/install/docker-compose.yml` (anexado a cada
> release): [Instalar em 10 minutos](../docs/install.md). Esta página descreve a pilha de
> demonstração, para quem desenvolve.

Pilha de demonstração com Docker Compose: **PostgreSQL** (`db`), **servidor AudiDashboard**
(`server`), **Caddy** (`proxy`, TLS + mTLS) e três **alvos de laboratório** intencionalmente
vulneráveis.

### Portas

| Porta (host) | Serviço | Descrição |
|---|---|---|
| 8443 | Caddy | Dashboard web + `/ca.pem` + `/enroll`. Certificado emitido pela CA interna do AudiDashboard para `AUDIDASH_DASHBOARD_HOSTS`. `/api` e `/api/*` respondem 404. |
| 9443 | Caddy | API dos dispositivos (`/api/*` apenas), **mTLS obrigatório**. Certificado de servidor emitido pela CA interna do AudiDashboard (a CLI fixa `ca.crt`). |
| 127.0.0.1:18080 | web-noheaders | nginx sem cabeçalhos de segurança e com banner `Server: nginx/1.x`. |
| 127.0.0.1:18443 | tls-expired | nginx com certificado autoassinado **expirado** (2020-01-02). |
| 127.0.0.1:16379 | redis-open | Redis sem senha, `protected-mode no`. |

Por padrão 8443/9443 também escutam só em `127.0.0.1` (`AUDIDASH_BIND_ADDRESS`). O servidor e o
PostgreSQL não publicam portas. O banco fica numa rede interna sem saída; o servidor tem saída para
webhooks, e-mail e SSO (`AUDIDASH_OFFLINE=true` fecha).

> **Atenção:** os alvos de laboratório são **intencionalmente inseguros**. Eles ficam presos a
> `127.0.0.1`; não os exponha em outra interface nem os use fora de uma demonstração.

### Passo a passo da demo

```sh
cd deploy
cp .env.example .env
# gere um valor para cada CHANGE_ME (4 segredos):
python -c "import secrets;print(secrets.token_urlsafe(48))"
docker compose up -d --build
docker compose exec server audidash-server create-admin --username admin
docker compose exec server audidash-server show-ca-fingerprint
docker compose exec server audidash-server create-enrollment-token --created-by admin
```

O último comando imprime o token (exibido uma única vez) e o comando de inscrição. No host:

```sh
audidash enroll --server https://localhost:8443 --api https://localhost:9443 \
  --name meu-notebook --token=<TOKEN> --ca-fingerprint <SHA-256>
audidash login
audidash demo
```

- Use `--token=<TOKEN>` (com `=`): tokens podem começar com `-`.
- O dashboard abre em <https://localhost:8443>. O navegador alertará sobre a CA interna do
  AudiDashboard; para evitar o alerta, importe `ca.crt` (`docker compose cp
  server:/data/proxy/ca.crt .`) no repositório de confiança do navegador.
- `audidash enroll --ca-fingerprint` baixa `/ca.pem`, confere a impressão digital **antes** de
  enviar o token e só então o envia por TLS verificado com essa CA. O certificado da porta 8443
  é emitido para `AUDIDASH_DASHBOARD_HOSTS` (padrão `localhost,127.0.0.1`), que deve conter o
  host usado em `--server`; ele é conferido e reemitido a cada inicialização, como o da 9443.
- Os segredos do `.env` **precisam ser URL-safe** (somente `A-Z a-z 0-9 - _`, como a saída de
  `token_urlsafe`): o segredo do proxy é inserido sem escape no Caddyfile e a senha do
  PostgreSQL na URL do banco.
- O certificado da porta 9443 é emitido pela CA interna para `AUDIDASH_API_HOSTS` (padrão
  `localhost,127.0.0.1`), que deve conter o host usado em `--api`. A cada inicialização do
  `server` ele é conferido (`audidash-server check-server-cert`) e reemitido se não for da CA
  atual, se vencer em menos de 30 dias ou se os SANs diferirem de `AUDIDASH_API_HOSTS`. Depois
  de mudar a lista: `docker compose up -d --force-recreate server proxy`.
- Parar e apagar tudo (inclusive dados e a CA): `docker compose down -v`.
- Esta pilha se chama `audidash-demo` no Docker, para nunca se misturar com uma instalação real
  (`audidash`). Se você já tinha dados nela antes da 0.8, ponha `COMPOSE_PROJECT_NAME=audidash` no
  `.env` para continuar com eles.

### Alertas

Os canais de webhook (Slack, Teams, Discord ou JSON) e de e-mail são cadastrados no dashboard,
na página **Alertas** (só administradores). O e-mail precisa de um servidor SMTP com TLS,
configurado no `.env`: `AUDIDASH_SMTP_HOST`, `AUDIDASH_SMTP_PORT`, `AUDIDASH_SMTP_TLS`,
`AUDIDASH_SMTP_FROM`, `AUDIDASH_SMTP_USERNAME` e `AUDIDASH_SMTP_PASSWORD`. Webhooks para
endereços internos são recusados, a menos que `AUDIDASH_ALERTS_ALLOW_PRIVATE_WEBHOOKS=1`.
O link das mensagens usa `AUDIDASH_PUBLIC_DASHBOARD_URL`.

### SSO (OpenID Connect)

1. Registre um aplicativo no provedor com o redirect URI
   `<AUDIDASH_PUBLIC_DASHBOARD_URL>/login/sso/callback` e peça a claim de grupos.
   - **Entra ID:** o emissor é `https://login.microsoftonline.com/<tenant>/v2.0`; em
     "Token configuration" adicione a claim `groups` (o valor é o ID do grupo).
   - **Google Workspace:** o emissor é `https://accounts.google.com`; o Google não envia grupos,
     então use um provedor intermediário (Keycloak) ou mapeie por outra claim.
   - **Okta:** o emissor é `https://<org>.okta.com/oauth2/default`, com a claim `groups`.
   - **Keycloak:** o emissor é `https://<host>/realms/<realm>`, com o mapper "Group Membership".
2. Faça o provedor informar o segundo fator e a hora do login, no ID token:
   - **Entra ID:** em "Token configuration", adicione as claims opcionais `amr` e `auth_time`
     (conforme a documentação da Microsoft; ainda não testado num tenant real).
   - **Okta:** já envia `amr` e `auth_time`.
   - **Keycloak** (testado na versão 26.8): no fluxo "browser", abra a engrenagem de "Username Password
     Form" e de "OTP Form" e dê a cada um um valor de referência (`pwd` e `otp`); depois adicione ao
     cliente o mapper "Authentication Method Reference (AMR)". O `auth_time` já vem.
   - **Outros:** o ID token precisa trazer `auth_time` e um `amr` com `mfa`, ou um
     `acr` que só exista com dois fatores, informado em `AUDIDASH_OIDC_MFA_ACR_VALUES`.

   Sem a prova do segundo fator, o login é recusado. Se o provedor já o exige mas não informa,
   `AUDIDASH_OIDC_REQUIRE_MFA=0` dispensa a prova (fica registrado em cada login). Sem `auth_time`,
   contas SSO não conseguem fazer ações críticas nem gerar códigos da CLI.
3. Preencha `AUDIDASH_OIDC_*` no `.env`, incluindo os grupos de cada perfil. Na instalação de um
   arquivo só, o segredo do cliente não vai no `.env`: veja [o guia](../docs/install.md).
4. Quem entra por SSO usa a CLI e o app desktop com um código de login gerado no dashboard
   (**Acesso pela CLI**). As contas locais continuam funcionando.

## English

> **Just want to install it?** Use the single file `deploy/install/docker-compose.yml`
> (attached to every release): [Install in 10 minutes](../docs/install.en.md). This page
> describes the demo stack, for developers.

Docker Compose demo stack: **PostgreSQL** (`db`), the **AudiDashboard server** (`server`),
**Caddy** (`proxy`, TLS + mTLS) and three intentionally vulnerable **lab targets**.

### Ports

| Host port | Service | Description |
|---|---|---|
| 8443 | Caddy | Web dashboard + `/ca.pem` + `/enroll`. Certificate issued by the AudiDashboard internal CA for `AUDIDASH_DASHBOARD_HOSTS`. `/api` and `/api/*` return 404. |
| 9443 | Caddy | Device API (`/api/*` only), **mutual TLS required**. Server certificate issued by the AudiDashboard internal CA (the CLI pins `ca.crt`). |
| 127.0.0.1:18080 | web-noheaders | nginx without security headers, `Server: nginx/1.x` banner. |
| 127.0.0.1:18443 | tls-expired | nginx with an **expired** self-signed certificate (2020-01-02). |
| 127.0.0.1:16379 | redis-open | Redis without a password, `protected-mode no`. |

8443/9443 also bind to `127.0.0.1` by default (`AUDIDASH_BIND_ADDRESS`). The server and
PostgreSQL publish no ports and sit on an internal network with no internet egress.

Caddy strips any client-supplied `X-Audidash-Proxy-Secret` / `X-Client-Cert-Fingerprint`
headers on both listeners, then sets the proxy secret, `X-Forwarded-For` (overwritten with the
TCP peer address) and, on 9443 only, the verified client certificate's SHA-256 fingerprint.

> **Warning:** the lab targets are **intentionally insecure**. They are bound to `127.0.0.1`;
> never expose them on another interface or use them outside a demo.

### Alerts

Webhook (Slack, Teams, Discord or JSON) and e-mail channels are added in the dashboard, on the
**Alertas** page (admins only). E-mail needs an SMTP server with TLS set in `.env`:
`AUDIDASH_SMTP_HOST`, `AUDIDASH_SMTP_PORT`, `AUDIDASH_SMTP_TLS`, `AUDIDASH_SMTP_FROM`,
`AUDIDASH_SMTP_USERNAME` and `AUDIDASH_SMTP_PASSWORD`. Webhooks to internal addresses are
refused unless `AUDIDASH_ALERTS_ALLOW_PRIVATE_WEBHOOKS=1`. Links use
`AUDIDASH_PUBLIC_DASHBOARD_URL`.

### SSO (OpenID Connect)

Register an app at the provider with the redirect URI
`<AUDIDASH_PUBLIC_DASHBOARD_URL>/login/sso/callback` and a groups claim (Entra ID: issuer
`https://login.microsoftonline.com/<tenant>/v2.0`, group IDs; Okta:
`https://<org>.okta.com/oauth2/default`; Keycloak: `https://<host>/realms/<realm>` with a Group
Membership mapper; Google sends no groups). The ID token must also carry `auth_time` and prove a
second factor: `amr` with `mfa`, or an `acr` listed in `AUDIDASH_OIDC_MFA_ACR_VALUES` (Entra ID: add
the optional claims `amr` and `auth_time`; Okta sends both). Without that proof the sign-in is
refused, unless `AUDIDASH_OIDC_REQUIRE_MFA=0`, which is audited at every sign-in; without
`auth_time` an SSO account cannot do critical actions. Fill `AUDIDASH_OIDC_*` in `.env` (in the
single-file install the client secret goes elsewhere: see [the guide](../docs/install.en.md)). SSO users sign the
CLI and the desktop app in with a one-time code from the dashboard (**Acesso pela CLI**). Local
accounts keep working.

### Demo walkthrough

```sh
cd deploy
cp .env.example .env
# generate a value for each CHANGE_ME (4 secrets):
python -c "import secrets;print(secrets.token_urlsafe(48))"
docker compose up -d --build
docker compose exec server audidash-server create-admin --username admin
docker compose exec server audidash-server show-ca-fingerprint
docker compose exec server audidash-server create-enrollment-token --created-by admin
```

The last command prints the one-time token and the enrolment command. On the host:

```sh
audidash enroll --server https://localhost:8443 --api https://localhost:9443 \
  --name my-laptop --token=<TOKEN> --ca-fingerprint <SHA-256>
audidash login
audidash demo
```

- Pass `--token=<TOKEN>` (with `=`): tokens may start with `-`.
- The dashboard is at <https://localhost:8443>. Browsers warn about the AudiDashboard internal
  CA; to avoid it, import `ca.crt` (`docker compose cp server:/data/proxy/ca.crt .`) into the
  browser's trust store.
- `audidash enroll --ca-fingerprint` downloads `/ca.pem`, checks the fingerprint **before**
  sending the token and then sends it only over TLS verified against that CA. The 8443
  certificate is issued for `AUDIDASH_DASHBOARD_HOSTS` (default `localhost,127.0.0.1`), which
  must include the host you pass to `--server`; it is checked and reissued on every start, like
  the 9443 one.
- Secrets in `.env` **must be URL-safe** (only `A-Z a-z 0-9 - _`, as `token_urlsafe`
  produces): the proxy secret is substituted raw into the Caddyfile and the PostgreSQL
  password into the database URL.
- The 9443 certificate is issued by the internal CA for `AUDIDASH_API_HOSTS` (default
  `localhost,127.0.0.1`), which must include the host you pass to `--api`. On every `server`
  start it is checked (`audidash-server check-server-cert`) and reissued if it is not from the
  current CA, expires within 30 days, or its SANs differ from `AUDIDASH_API_HOSTS`. After
  changing the list: `docker compose up -d --force-recreate server proxy`.
- Stop and delete everything (data and CA included): `docker compose down -v`.
- Docker calls this stack `audidash-demo`, so it never mixes with a real install (`audidash`). If you
  already had data in it before 0.8, put `COMPOSE_PROJECT_NAME=audidash` in `.env` to keep using it.
