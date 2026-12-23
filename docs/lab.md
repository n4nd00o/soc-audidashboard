# Roteiro de testes

[English](lab.en.md)

Para testar o AudiDashboard inteiro sozinho, de graça, em cerca de uma hora. Você não precisa saber
programar. Precisa do Docker aberto, de um celular com um aplicativo autenticador e, na parte 4, do
[uv](https://docs.astral.sh/uv/getting-started/installation/) e do código do projeto.

Faça na ordem. Se algo não aparecer como descrito, veja a última coluna, anote o número do passo e siga.
**Use só dados inventados.**

## 1. Servidor e pessoas

| # | Faça | Deve aparecer | Se não aparecer |
|---|---|---|---|
| 1 | Siga a parte **1. Servidor** do [guia de instalação](install.md), até criar o administrador. | A **Visão geral**, sem nenhum achado. | Rode `docker compose ps -a` e `docker compose logs` na pasta do servidor. |
| 2 | Clique em **Sair** e entre de novo. Espere o código do celular mudar antes. | Um quadro **Último acesso**, com a data e o endereço da entrada anterior. | Cada código vale uma vez: espere o próximo. |
| 3 | Em **Usuários**, crie `teste`, com o perfil Analista. Copie a senha temporária. | A senha aparece uma vez só. | Repita: o quadro vermelho diz o que faltou. |
| 4 | Numa janela anônima, entre como `teste` com a senha temporária. | O QR code do segundo fator e, depois, a página que obriga a escolher uma senha. | Confira se a senha foi copiada inteira. |
| 5 | Ainda como `teste`, abra `https://localhost:8443/users`. | Acesso negado. | **Pare e anote**: é uma falha de segurança. |
| 6 | Volte ao administrador e espere mais de 5 minutos. Em **Usuários**, clique em **Repor acesso** de `teste`. | A página **Confirme que é você**. Depois do código, repita a ação e aparece uma senha nova. | Se não pedir o código, **anote**: é uma falha de segurança. |
| 7 | Volte à janela anônima e recarregue. | A sessão de `teste` caiu: aparece o login. | **Anote**: é uma falha de segurança. |

## 2. App e primeiro plugin

| # | Faça | Deve aparecer | Se não aparecer |
|---|---|---|---|
| 1 | Instale o app pelo arquivo da release, como diz o [guia](install.md#2-app-desktop). | O app abre na página **Catálogo**, com os plugins. | O sistema avisa que o app não é assinado: o guia mostra como continuar. |
| 2 | No painel, em **Dispositivos**, digite um nome e clique em **Gerar token**. Copie o convite. | Um texto que começa com `audidash-invite:v1:`. | Só administradores geram convites. |
| 3 | No app, **Conta › Cadastrar dispositivo…**. Cole o convite, clique em **Usar convite** e siga até **Cadastrar**. | O dispositivo aparece em **Dispositivos**, no painel. | O convite vale uma vez e por 24 horas: gere outro. |
| 4 | No app, **Conta › Entrar…**, com o administrador. | A conta aparece como conectada. | Espere o código do celular mudar. |
| 5 | No painel, em **Ativos**, crie um ativo do tipo web, com o endereço `example.com`. | O ativo na lista. | O quadro vermelho diz o que faltou. |
| 6 | No app, em **Executar**, escolha `http-security-headers`, esse ativo e o parâmetro `url=https://example.com/`. Marque **Enviar ao servidor** e execute. | Os achados no app e, em **Achados**, no painel. | A mensagem do app diz o motivo. Copie para o relato. |

## 3. Auditoria, backup e chave

| # | Faça | Deve aparecer | Se não aparecer |
|---|---|---|---|
| 1 | Em **Auditoria**, clique em **Verificar integridade**. | "A cadeia de auditoria está íntegra", e as suas ações na lista. | **Anote** o número do registro que ele apontar. |
| 2 | Faça o backup e a restauração do [guia de backup](backup.md), na mesma máquina. | Depois de restaurar, você entra com a mesma senha e o mesmo celular, e os achados estão lá. | Guarde o arquivo do backup e a mensagem que apareceu. |
| 3 | Troque a chave do servidor, no mesmo guia. | Você entra como antes, e **Verificar integridade** passa. | `docker compose logs migrate` diz o motivo. |
| 4 | Apague tudo: `docker compose down -v`. | O painel deixa de abrir. | Confira se está na pasta do servidor. |

## 4. Laboratório: login corporativo, alertas, nuvens e Windows

O laboratório é outra instalação, só para teste, com serviços que imitam os de uma empresa. Ele não
interfere na das partes 1 a 3. Rode na pasta do projeto:

| # | Faça | Deve aparecer | Se não aparecer |
|---|---|---|---|
| 1 | `uv run python -m lab up` | Os endereços e os códigos do momento. | A última linha diz o que faltou. O mais comum é o Docker fechado. |
| 2 | `uv run python -m lab windows` (só no Windows) | "Pronto", e uma janela do Windows Sandbox, que você não precisa usar. | Ligue **Área Restrita do Windows** em **Recursos do Windows** e reinicie. |
| 3 | `uv run python -m lab check` | `[ok]` em todas as linhas. Leva de 2 a 3 minutos. | Cada `[FALHOU]` diz o motivo na tela: copie a linha. O relatório fica em `lab/.state/relatorio.md`. |
| 4 | Abra o painel do laboratório e clique em **Entrar com a conta corporativa**. Entre como `ana`: a senha está em `lab/.state/pessoas.txt`, e o código, em `lab status`. | Você entra, e o menu mostra **Usuários**. | Espere o código mudar e tente de novo. |
| 5 | Saia e entre como `davi`, numa janela anônima. | Recusado: "O provedor não confirmou o segundo fator". | **Anote**: é uma falha de segurança. |
| 6 | Como `ana`, em **Alertas**, adicione um canal de e-mail para `eu@lab.test` e clique em **Enviar alerta de teste**. | A mensagem na página de e-mails do laboratório. | Veja **Últimas entregas**, na mesma página. |
| 7 | Em **Achados**, filtre por um ativo que termina em `-weak` e abra um achado. | O problema, a evidência e o que fazer. | Rode o `check` antes: é ele que cria esses achados. |
| 8 | Feche a janela do Sandbox e rode `uv run python -m lab down`. | "Laboratório removido". | Rode de novo com o Docker aberto. |

O app desktop não se conecta ao laboratório: `panel.localhost` só funciona em navegadores.

## Como relatar

Anote o passo (por exemplo, 2.6), o que apareceu e o seu sistema. Junte o `lab/.state/relatorio.md`, que
não tem senhas. Falhas de segurança não vão para uma issue pública: veja [SECURITY.md](../SECURITY.md).

## O que este roteiro não prova

- Contas reais de AWS, Azure e Google: as do laboratório são simuladas.
- Entra ID, Okta e outros provedores reais: o laboratório usa o Keycloak.
- Um Windows Server: o Windows testado é o do Sandbox.
- Um servidor de e-mail da internet, e o uso por muitas pessoas ao mesmo tempo.
