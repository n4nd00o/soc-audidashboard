# Backup e restauração

[English](backup.en.md)

Os comandos valem para a instalação do guia [Instalar em 10 minutos](install.md), rodados na pasta
do `docker-compose.yml`, tanto no PowerShell quanto no terminal do Linux e do macOS.

## Fazer o backup

O servidor fica fora do ar por alguns segundos, para o banco e os arquivos saírem do mesmo instante.

```bash
docker compose stop
```

```bash
docker run --rm --user 0 --network none --entrypoint sh -v audidash_db_data:/v/db_data:ro -v audidash_server_data:/v/server_data:ro -v audidash_secrets:/v/secrets:ro -v "${PWD}:/backup" $(docker compose images -q db) -c "umask 077 && tar -czf /backup/audidash-backup.tmp -C /v . && tar -tzf /backup/audidash-backup.tmp > /dev/null && mv /backup/audidash-backup.tmp /backup/audidash-backup.tar.gz"
```

```bash
docker compose up -d
```

No Linux, o arquivo fica em nome do root. Para poder copiá-lo:

```bash
sudo chown "$USER" audidash-backup.tar.gz
```

Guarde o `audidash-backup.tar.gz` (e o `.env`, se você criou um) em outro lugar, **cifrado**: ele
traz o banco inteiro e as chaves do servidor. Quem tiver esse arquivo tem o sistema todo.

**Apague os backups antigos.** Eles mantêm achados que o painel já apagou e contas que foram removidas, e
restaurar um traz tudo de volta. Se você não tem uma regra da sua organização, 90 dias é um bom começo.
Depois de restaurar, remova de novo as contas que tinham sido removidas desde a data do backup.

## Restaurar

Em uma máquina nova, ponha o `docker-compose.yml` da **mesma versão** e o backup na mesma pasta.

Na máquina antiga, a instalação atual precisa sair antes. **Guarde uma segunda cópia dela:** renomeie o
backup que vai restaurar para `audidash-backup-bom.tar.gz`, faça outro backup agora e renomeie-o para
`audidash-backup-2.tar.gz`. Devolva ao primeiro o nome `audidash-backup.tar.gz` e só então rode
`docker compose down -v`, que apaga os dados. Se a restauração falhar, você volta com o segundo.

```bash
docker compose create
```

```bash
docker run --rm --user 0 --network none --entrypoint sh -v audidash_db_data:/v/db_data -v audidash_server_data:/v/server_data -v audidash_secrets:/v/secrets -v "${PWD}:/backup" $(docker compose images -q db) -c "if [ -e /v/db_data/PG_VERSION ]; then echo 'ja existe um banco aqui: nada foi restaurado'; exit 1; fi; tar -xzf /backup/audidash-backup.tar.gz -C /v"
```

```bash
docker compose up -d
```

Depois confira a auditoria:

```bash
docker compose exec server audidash-server audit verify
```

## Se só o banco foi restaurado

O servidor guarda, fora do banco, uma marca do último registro conferido da auditoria. Se você
voltar só o banco para um momento anterior, a conferência avisa que registros foram apagados do fim,
porque foram mesmo. Se foi você quem
restaurou, siga os passos abaixo.

Primeiro, passe os dados para a chave atual do servidor, com ele parado. Se a chave nunca foi
trocada, o comando só diz que não há nada a fazer:

```bash
docker compose stop server
```

```bash
docker compose run --rm migrate rotate-secret-key --after-restore
```

```bash
docker compose up -d
```

Depois, aceite a auditoria restaurada:

```bash
docker compose exec server audidash-server audit accept-restore
```

O `accept-restore` recusa uma auditoria alterada e deixa o aceite registrado na auditoria. Se você **não**
restaurou nada, não aceite: trate como um possível ataque.

## Trocar a chave do servidor

A chave cifra os autenticadores e os canais de alerta e sela a auditoria. **Faça um backup antes** e
rode os três comandos em seguida, sem nada entre eles. Senhas, sessões e dispositivos não mudam.

```bash
docker compose run --rm --no-deps --entrypoint audidash-server init init-secrets --new-secret-key
```

```bash
docker compose stop server
```

```bash
docker compose up -d
```

Antes de o servidor subir, a etapa `migrate` passa tudo para a chave nova de uma vez: ou tudo muda, ou
nada muda. Se ela falhar, o servidor não sobe, e `docker compose logs migrate` mostra o motivo. Para
conferir, rode `docker compose exec server audidash-server audit verify`. As chaves antigas continuam
no volume privado só para abrir backups antigos: o servidor em uso não as aceita mais.

**Se alguém viu os arquivos do servidor, trocar a chave não basta.** Quem viu pode já ter copiado os
segredos dos autenticadores, os endereços dos webhooks, a chave da autoridade certificadora e a senha
do banco. Troque a chave e depois:

1. reponha o acesso de cada pessoa em **Usuários › Repor acesso**, com "também o autenticador";
2. gere webhooks novos no Slack, Teams ou Discord e recadastre os canais de alerta;
3. faça uma instalação nova e inscreva os computadores de novo: é o único jeito de trocar a
   autoridade certificadora e a senha do banco.

Na instalação pelo código, com `deploy/.env`: copie o valor atual para `AUDIDASH_SECRET_KEY_PREVIOUS`,
ponha um valor novo em `AUDIDASH_SECRET_KEY`, rode `docker compose up -d` e, depois da conferência,
apague a linha `AUDIDASH_SECRET_KEY_PREVIOUS`.

## Levar a auditoria para fora

```bash
docker compose exec -T server audidash-server audit export
```

Escreve um registro por linha, em JSON. Com `--after-seq N`, só os registros depois do número `N`.
