# Guia do app desktop

> Projeto estudantil, versão `0.3.0-alpha.1`. Use apenas em sistemas que você possui ou que tem
> autorização explícita para auditar. English: [desktop.en.md](desktop.en.md).

O app desktop (PySide6) faz o mesmo que a CLI `audidash`, com interface gráfica, e compartilha o
mesmo cliente (`audidash_core.client.service`), a mesma configuração e o mesmo certificado de
dispositivo: o que você inscreve na CLI vale para o app e vice-versa.

## Instalar e abrir

Requisitos mínimos dos binários: **Windows 10+** (x64), **macOS 14+ em Apple Silicon** e
**Linux com glibc ≥ 2.35** (Ubuntu 22.04 ou mais novo, x64).

- **Binário pronto**: baixe o arquivo do seu sistema na página de Releases, confira o hash com o
  `SHA256SUMS.txt` e extraia. Os binários **não são assinados** (veja
  [Problemas comuns](#problemas-comuns)).
- **A partir do código-fonte**: `uv sync` e `uv run audidash-desktop`. `--version` imprime a
  versão e sai (no Linux e no macOS). No Windows o app é um programa de janela, sem console
  (tanto o `.exe` do binário quanto o comando instalado pelo `uv`): ali `--version` não imprime
  nada, só termina com código de saída 0.

## Primeiros passos

1. Abra **Conta › Configurações**.
2. **Diretório de plugins**: o app já usa os plugins incluídos (no binário) ou os do repositório
   (desenvolvimento). Para usar outra pasta, "Escolher diretório de plugins…".
3. **Python**: os instaladores da release já trazem o seu, e não há nada a fazer. Fora deles (pelo
   código, por exemplo), plugins em Python precisam de um Python **3.12 ou mais novo do sistema**; o app
   nunca roda plugins com o próprio executável. "Detectar" procura no PATH (`python3`, `python`)
   e, no Windows, no inicializador `py` (o Python 3 mais novo e as demais instalações);
   "Escolher…" abre um seletor de arquivo; você também pode digitar o caminho completo
   (absoluto) e clicar em "Validar e salvar". Em todos os casos o caminho é validado (o app
   executa `<python> --version` e exige 3.12+) antes de ser salvo. Sem Python válido, a página
   Executar avisa e só permite plugins que não são Python.
   - **macOS**: um app aberto pelo Finder recebe um PATH mínimo, e o `/usr/bin/python3` da Apple
     é só um atalho para as ferramentas de linha de comando. Configure o caminho manualmente com
     "Escolher…" (por exemplo `/opt/homebrew/bin/python3` ou o Python do python.org em
     `/Library/Frameworks/Python.framework/Versions/3.12/bin/python3`).
4. **Tema**: claro ou escuro.

Sem servidor você já consegue navegar pelo **Catálogo** e rodar plugins localmente; o envio ao
servidor exige inscrição e login.

## Catálogo e revisão de plugins

O **Catálogo** lista os plugins com o nível de confiança (`official`, `verified`, `community`),
que vem do catálogo assinado, nunca do manifesto do plugin. A revisão mostra o código-fonte do
plugin. Dois avisos aparecem em destaque:

- **Caracteres Unicode ocultos** (Trojan Source): caracteres de controle bidirecional ou
  invisíveis que fazem o código parecer diferente do que executa.
- **Integridade**: o hash de algum arquivo não confere com o manifesto.

A visualização mostra no máximo 512 KiB por arquivo; um arquivo maior aparece **truncado na
visualização**. Para plugins `official`/`verified` isso é só um aviso (a integridade completa é
conferida antes de executar); um plugin `community` com arquivo acima desse limite não pode ser
revisado por completo e, por isso, não é executado.

Plugins `community` só rodam depois de você revisar o código-fonte e confirmar. Revise antes de
executar: o plugin roda com as suas permissões.

## Inscrever o dispositivo (assistente)

**Conta › Cadastrar dispositivo…** abre um assistente em duas etapas.

**Jeito mais fácil: convite.** No dashboard, um administrador vai em **Dispositivos**, digita o
nome do computador e clica em **Gerar token**; a página mostra um **convite** (um texto que
começa com `audidash-invite:v1:`). Cole-o no campo **Convite** do assistente e clique em **Usar
convite**: endereços, nome, impressão digital da CA e token são preenchidos sozinhos. Depois é só
**Verificar servidor** › **Avançar** › **Cadastrar**. O convite vale por 24 horas, uma única vez,
e deve ser tratado como uma senha.

Sem convite, preencha à mão:

1. **Verificar o servidor**: informe a URL do dashboard (`:8443`), a URL da API (`:9443`), um
   nome para o dispositivo e, de preferência, a **impressão digital SHA-256 da CA** que o
   administrador obtém com `audidash-server show-ca-fingerprint`. O app baixa a CA do servidor
   (certificado público, nenhum segredo é enviado) e a confere.
2. **Token**: só depois da verificação o app pede o token de inscrição (uso único, gerado por um
   administrador) e cadastra o dispositivo.

- **Com impressão digital** (recomendado): se o SHA-256 da CA for diferente, o app **para antes
  de enviar o token** ("possível interceptação"). Se conferir, o token só trafega por TLS
  verificado com essa CA.
- **Sem impressão digital** (primeiro contato inseguro): o app mostra a impressão digital que
  recebeu e exige que você marque a confirmação de que a conferiu com o administrador. O token
  então trafega por TLS verificado com **a CA que você confirmou** (confiança no primeiro uso).
  Se ninguém comparar de verdade e a CA mostrada for de um atacante na rede, ele pode capturar o
  token e inscrever o próprio dispositivo no seu lugar. Use só em rede que você controla.

Ao final, a chave e o certificado do dispositivo e a CA ficam na pasta de configuração. Com o
dispositivo já cadastrado, o botão fica desativado: para substituir a identidade use a CLI
(`audidash enroll --force`).

## Login

**Conta › Entrar…**: usuário, senha e o código TOTP de 6 dígitos. O estado da sessão aparece na
Conta ("Sessão expirada ou não iniciada — faça login" quando é preciso entrar de novo). Depois do
login, **Sincronizar plugins verificados** atualiza a lista de hashes `verified` do servidor.

## Executar e cancelar

1. Em **Executar**, escolha o plugin, o alvo (ativo do servidor ou digitado) e os parâmetros.
2. O app mostra as **permissões** do plugin e pede confirmação; para `community`, a revisão do
   código vem antes.
3. "Executar…" abre essa confirmação, e o botão "Executar" dela inicia o plugin; "Cancelar"
   encerra o plugin e todos os seus processos filhos.
4. Marque "Enviar ao servidor" para enviar o resultado (exige login).

## Alvos remotos (SSH e WinRM) e credenciais

Plugins com `execution: remote` rodam **no alvo**: o script vai por SSH (ativos Linux, plugins Bash)
ou por WinRM/PSRP (ativos Windows, plugins PowerShell) e nada é gravado no disco do alvo. O
alvo é o **ativo do servidor** escolhido em Executar (é preciso login). Cada ativo precisa de uma
conexão configurada uma vez, em **Alvos**:

1. **Conexão remota…**: escolha SSH ou WinRM, o usuário e a porta (padrão 22 para SSH, 5986 para
   WinRM). Há a opção "Usar o agente SSH" e, no WinRM, a autenticação ("Negotiate (Kerberos ou
   NTLM)" ou "Somente Kerberos") e, se preciso, um certificado de CA em PEM ("Escolher arquivo de
   CA…"). O host é **fixado** ao salvar: se o servidor mudar o endereço do ativo, a execução é
   bloqueada até você salvar a conexão de novo. Nenhuma senha fica nesta janela.
2. **Credenciais…**: cadastre o segredo de login no chaveiro do sistema, como "Senha SSH",
   "Arquivo de chave SSH (caminho)", "Senha da chave SSH" ou "Senha WinRM". O campo de valor é
   mascarado e os valores nunca são exibidos depois; "Excluir" remove um nome. Sem chaveiro
   utilizável o cadastro falha: não há gravação em texto puro.
3. **Chave de host desconhecida** (primeira conexão SSH): a janela mostra host, porta, tipo e a
   impressão digital SHA-256, em texto selecionável. Compare com o administrador do alvo. O botão
   padrão é **Cancelar**. Só **Confiar e continuar** grava a chave (depois de lê-la de novo do
   alvo e conferir a mesma impressão digital) e repete a execução uma vez.
4. **A chave do host mudou**: a janela mostra a chave esperada e a recebida, e não tem botão de
   confiar. Nada foi enviado ao alvo. Se a mudança for legítima, remova a chave antiga em
   **Configurações › Chaves de host conhecidas** e execute de novo.
5. **Plugins com privilégio root** (`privilege: root`) rodam com `sudo -n` no alvo, o que equivale
   a root. Antes da revisão normal aparece **Executar como root**, a única resposta que confirma a
   execução. Use uma conta de auditoria dedicada no alvo (veja [SECURITY.md](../SECURITY.md)).

Em **Configurações › Chaves de host conhecidas** você vê as chaves que confiou (host, porta,
impressão digital), pode remover uma por vez ou "Limpar todas" (pede confirmação).

Os plugins de execução remota são os da onda 1 (6 Linux, 5 Windows). Eles estão no catálogo
assinado e aparecem como `official`.

## Contas de nuvem (AWS, Azure e GCP)

Plugins de nuvem (`connection: cloud_api`) rodam na sua máquina contra um **ativo do servidor**
do tipo `aws`, `azure` ou `gcp`, cujo endereço é o id da conta, o GUID da assinatura ou o id do
projeto. Em **Alvos**, para cada ativo:

1. **Conexão de nuvem…**: mostra o provedor e o **id fixado**, em texto selecionável. Na AWS você
   escolhe as regiões. Ao salvar, o app busca o ativo de novo no servidor; se o endereço ou o tipo
   mudou, a janela mostra o novo valor e pede um segundo clique em Salvar. Trocar uma conta já
   fixada abre uma confirmação com o id antigo e o novo, com **Cancelar** como padrão.
2. **Credenciais…**: os nomes seguem o provedor do ativo. Ficam visíveis só os valores que não são
   segredo (ARN do papel, ids do diretório e do aplicativo) e os caminhos de arquivo (chave da
   conta de serviço do GCP, escolhida com "Escolher arquivo…"). O formulário fica bloqueado enquanto
   o valor é gravado.
3. **Executar**: plugins `official` e `verified` recebem os tokens que declaram. Um plugin
   `community` abre a janela **Credenciais de nuvem**, com uma caixa por token, todas desmarcadas,
   e **Cancelar** como padrão; "Permitir e executar" só fica ativo com uma caixa marcada. A janela
   explica que o token vale para tudo o que a identidade alcança e que o isolamento protege os seus
   arquivos, não a nuvem: o plugin recebe o token mesmo isolado.

Use uma identidade só de leitura para a auditoria. Passo a passo por provedor no
[README](../README.md#auditoria-de-nuvem).

## Resultados, histórico e exportação

**Resultados** lista as **últimas 50 execuções** com pontuação e achados (já sanitizados).
"Exportar JSON" grava o resultado em um arquivo que você escolhe; "Reenviar" tenta o envio de
novo (só quando o alvo da execução é o endereço ou o nome do ativo; marca a execução como
enviada); "Limpar histórico" apaga os arquivos locais.

## Onde ficam os arquivos

Pasta de configuração (`%LOCALAPPDATA%\audidash\audidash` no Windows, `~/.config/audidash` no
Linux, `~/Library/Application Support/audidash` no macOS), com permissão restrita ao usuário (em
POSIX; no Windows valem as permissões da pasta do perfil):

| Arquivo | Conteúdo |
|---|---|
| `device.key`, `device.crt`, `ca.crt` | Chave privada do dispositivo, certificado e CA fixada |
| `server.json` | URLs do dashboard e da API e o ID do dispositivo |
| `token.json` | Token de sessão (expira) |
| `verified.json` | Cache dos hashes de plugins verificados |
| `history/` | Uma execução por arquivo JSON |
| `known_hosts` | Chaves SSH que você confiou (só do app, não o `~/.ssh`); 0600 em POSIX |
| `remote_targets.json` | Conexão remota de cada ativo (host fixado, usuário, porta); sem segredos |
| `cloud_targets.json` | Conta de nuvem fixada de cada ativo (provedor, id, regiões); sem segredos |
| `logs/desktop.log` | Log rotativo (1 MiB x 3), com mascaramento |

As preferências (diretório de plugins, Python, tema) ficam no armazenamento de configurações do
Qt do sistema.

## Problemas comuns

- **"Python não encontrado" / só plugins que não são Python**: instale Python 3.12+ e use
  Conta › Configurações › "Detectar" ou "Escolher…". Python mais antigo é recusado. No macOS,
  informe o caminho manualmente (veja [Primeiros passos](#primeiros-passos)).
- **Linux: o app não abre e cita o plugin `xcb`**: instale a biblioteca que falta com
  `sudo apt install libxcb-cursor0`.
- **Sessão expirada**: faça login de novo (o token e a sessão têm validade curta).
- **Impressão digital diferente**: o token não foi enviado. Confirme o valor com o
  administrador; se continuar diferente, não prossiga (pode ser interceptação ou outro servidor).
- **"Chaveiro do sistema indisponível ou bloqueado"**: no Linux, instale e desbloqueie um serviço
  de segredos (por exemplo GNOME Keyring ou KWallet). Não há alternativa em texto puro.
- **"Endereço do ativo mudou"**: o servidor informa outro endereço para o ativo. Confira-o e salve
  a conexão remota de novo.
- **"Autenticação recusada" / "Não foi possível conectar"**: confira usuário, porta e credencial em
  Alvos. Os segredos nunca são exibidos; cadastre-os de novo em Credenciais… se necessário.
- **SmartScreen (Windows)**: "Mais informações" › "Executar assim mesmo", depois de conferir o
  hash.
- **Gatekeeper (macOS, só Apple Silicon)**: o app não abre de dentro do `.dmg`. Copie e libere, no
  Terminal: `cp -R "/Volumes/SOC AudiDashboard" ~/AudiDashboard`, depois
  `xattr -dr com.apple.quarantine ~/AudiDashboard`, e abra `~/AudiDashboard/audidash-desktop`.
- Logs: `logs/desktop.log` na pasta de configuração (segredos são mascarados, mas revise antes de
  compartilhar).
