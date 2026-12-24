# Instalar em 10 minutos

> [English](install.en.md)

São duas partes: o **servidor** (o dashboard, instalado uma vez por quem administra) e o
**app desktop** (instalado por cada analista). Não é preciso clonar o repositório, compilar nada
nem gerar senhas à mão.

## 1. Servidor

**Você precisa de:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows
ou macOS) ou Docker Engine com Compose v2 (Linux), aberto e rodando.

1. Crie uma pasta, por exemplo `audidash`.
2. Na página da [última release](../../../releases), baixe o arquivo **`docker-compose.yml`**
   para dentro dessa pasta.
3. Abra um terminal **nessa pasta** e rode:

   ```bash
   docker compose up -d
   ```

   Na primeira vez o Docker baixa as imagens (alguns minutos). As senhas internas são criadas
   sozinhas e ficam guardadas num volume privado do Docker.
4. Abra <https://localhost:8443>. O navegador vai avisar que o certificado não é conhecido: é a
   CA interna do AudiDashboard. Antes de aceitar, confira que é mesmo o seu servidor: rode

   ```bash
   docker compose exec server audidash-server show-ca-fingerprint
   ```

   e compare com a impressão digital SHA-256 da CA raiz que o navegador mostra (clique em
   "Avançado" › ver certificado). Se forem iguais, aceite e continue (uma vez por navegador).
5. Clique em **crie o administrador**. A página pede um **código de instalação**, que prova que
   foi você quem instalou. Para vê-lo, rode na mesma pasta:

   ```bash
   docker compose exec server audidash-server setup-code
   ```

6. Digite o código, escolha usuário e senha (12 caracteres ou mais) e, na tela seguinte, leia o
   QR code com um aplicativo autenticador no celular (Google Authenticator, Microsoft
   Authenticator, Aegis…). Pronto: você está no dashboard.

O código de instalação deixa de valer assim que o primeiro administrador existe.

### Comandos úteis

| Para | Rode na pasta do servidor |
|---|---|
| Parar | `docker compose stop` |
| Iniciar de novo | `docker compose up -d` |
| Ver o que está acontecendo | `docker compose logs -f server` |
| Atualizar para uma release nova | veja [Atualizar](#atualizar) (os dados ficam) |
| Fazer backup e restaurar | veja [Backup e restauração](backup.md) |
| Apagar tudo (dados incluídos) | `docker compose down -v` |

Não apague só o volume `secrets`: a senha do banco seria recriada e não bateria com o banco
existente. Para recomeçar do zero, use `docker compose down -v`, que apaga os dois.

### Atualizar

1. **Faça um backup** ([passo a passo](backup.md)). É ele que permite voltar à versão antiga.
2. **Vindo da `0.7.0-alpha.1`**, confira estes pontos. As opções vão num arquivo `.env`, na mesma
   pasta do `docker-compose.yml`:
   - **Dados antigos.** A `0.8.0-rc.1` apaga sozinha execuções e achados com mais de 365 dias, cerca
     de uma hora depois de ligar. Para guardá-los, escreva `AUDIDASH_RETENTION_AUTO=0`.
   - **Login corporativo (SSO).** O provedor precisa informar que o segundo fator foi usado, ou o
     login é recusado. Configure-o antes ([como fazer](../deploy/README.md)).
     `AUDIDASH_OIDC_REQUIRE_MFA=0` mantém o comportamento antigo, menos seguro.
   - **Internet.** O servidor passa a poder abrir conexões, para enviar alertas e usar o SSO. Se
     você não usa nenhum dos dois, `AUDIDASH_OFFLINE=true` fecha essa saída.
3. Troque o `docker-compose.yml` pelo da release nova e rode `docker compose up -d`.
4. Atualize também o app em cada computador: a chave que assina os plugins mudou, e o app antigo os
   mostra como "da comunidade".

### Acessar de outros computadores

Por padrão o dashboard só abre em `localhost`. **Crie o administrador antes** de abrir para a
rede: enquanto não existe nenhuma conta, a página `/setup` fica visível para quem alcançar a
porta (o código de instalação continua necessário). Depois, crie na mesma pasta um arquivo
`.env` com o endereço da máquina (exemplo com `192.168.0.10`):

```dotenv
AUDIDASH_BIND_ADDRESS=0.0.0.0
AUDIDASH_DASHBOARD_HOSTS=localhost,127.0.0.1,192.168.0.10
AUDIDASH_API_HOSTS=localhost,127.0.0.1,192.168.0.10
AUDIDASH_PUBLIC_DASHBOARD_URL=https://192.168.0.10:8443
AUDIDASH_PUBLIC_API_URL=https://192.168.0.10:9443
```

e rode `docker compose up -d` de novo. Esse arquivo não tem nenhum segredo. Não exponha as
portas 8443 e 9443 à internet sem um firewall; no Linux, as portas publicadas pelo Docker passam
por fora do `ufw`/`firewalld`. Alertas por e-mail e
login corporativo (SSO) usam as variáveis descritas em [deploy/README.md](../deploy/README.md).

### Alertas por e-mail e login corporativo (opcional)

Webhooks (Slack, Teams, Discord) não precisam de nada aqui: cadastre em **Alertas**. Para e-mail, crie
ou edite o arquivo `.env` na mesma pasta:

```dotenv
AUDIDASH_SMTP_HOST=smtp.exemplo.com
AUDIDASH_SMTP_FROM=audidash@exemplo.com
AUDIDASH_SMTP_USERNAME=audidash@exemplo.com
```

A senha não vai nesse arquivo. O comando abaixo pede a senha, sem mostrá-la, e a guarda no volume
privado:

```bash
docker compose run --rm --no-deps --entrypoint audidash-server init init-secrets --set smtp_password
```

```bash
docker compose up -d
```

```bash
docker compose restart server
```

Para o login corporativo, siga esta ordem. Primeiro, guarde o segredo do cliente, que o provedor
mostrou ao registrar o aplicativo:

```bash
docker compose run --rm --no-deps --entrypoint audidash-server init init-secrets --set oidc_client_secret
```

Depois, preencha no `.env` as variáveis `AUDIDASH_OIDC_*` do [guia do SSO](../deploy/README.md), menos
`AUDIDASH_OIDC_CLIENT_SECRET`, que esta instalação ignora. Por fim, aplique:

```bash
docker compose up -d
```

```bash
docker compose restart server
```

Se o painel não voltar, falta algum valor: `docker compose logs server` diz qual.

O servidor precisa de saída para a internet só para esses três usos. Para fechá-la, ponha
`AUDIDASH_OFFLINE=true` no `.env` e rode `docker compose down` e `docker compose up -d`.

## 2. App desktop

Veja [Baixar o app](../README.md#baixar-o-app): baixe o arquivo do seu sistema na mesma página da
release, confira o hash e abra. Para ligar o computador ao servidor:

1. No dashboard, em **Dispositivos**, digite o nome do computador e clique em **Gerar token**.
   Copie o **convite** que aparece (trate-o como uma senha; vale 24 horas, uma vez).
2. No app, em **Conta › Cadastrar dispositivo**, cole o convite, clique em **Usar convite**,
   depois em **Verificar servidor**, **Avançar** e **Cadastrar**. Na linha de comando:
   `audidash enroll --invite`.
3. Faça login em **Conta › Entrar** ([guia do app](desktop.md)).

## Problemas comuns

- **`docker: command not found` ou "Cannot connect to the Docker daemon"**: o Docker não está
  instalado ou não está aberto. Abra o Docker Desktop e espere ele ficar verde.
- **A página não abre**: espere um minuto depois do `up -d` (o primeiro início cria o banco e a
  CA) e veja `docker compose logs server`.
- **Porta 8443 ou 9443 em uso**: outro programa está usando a porta; feche-o ou mude as portas em
  `ports:` no `docker-compose.yml`.
- **"o servidor já tem contas"** ao pedir o código: alguém já criou o administrador; entre por
  <https://localhost:8443/login>.
- **Alguém esqueceu a senha ou perdeu o celular**: um administrador clica em **Usuários › Repor
  acesso** e marca "também o autenticador" se o celular foi perdido. Aparece uma senha temporária,
  que vale 24 horas.
- **O único administrador ficou trancado fora**: na pasta do servidor, rode
  `docker compose exec server audidash-server reset-admin --username NOME`. Ele pede uma senha
  nova (que não aparece na tela) e, no próximo login, você cadastra o autenticador de novo.
