# Guia do app desktop

> Projeto estudantil, versão `0.3.0-alpha.1`. Use apenas em sistemas que você possui ou que tem
> autorização explícita para auditar. English: [desktop.en.md](desktop.en.md).

O app desktop (PySide6) faz o mesmo que a CLI `audidash`, com interface gráfica, e compartilha o
mesmo cliente (`audidash_core.client.service`), a mesma configuração e o mesmo certificado de
dispositivo: o que você inscreve na CLI vale para o app e vice-versa.

## Instalar e abrir

- **Binário pronto**: baixe o arquivo do seu sistema na página de Releases, confira o hash com o
  `SHA256SUMS.txt` e extraia. Os binários **não são assinados** (veja
  [Problemas comuns](#problemas-comuns)).
- **A partir do código-fonte**: `uv sync` e `uv run audidash-desktop`. `--version` imprime a
  versão e sai.

## Primeiros passos

1. Abra **Conta › Configurações**.
2. **Diretório de plugins**: o app já usa os plugins incluídos (no binário) ou os do repositório
   (desenvolvimento). Para usar outra pasta, "Escolher diretório de plugins…".
3. **Python**: plugins em Python precisam de um Python **3.12 ou mais novo do sistema**; o app
   nunca roda plugins com o próprio executável. Clique em "Detectar" ou "Escolher…" e depois
   "Validar e salvar" (o app executa `<python> --version` e exige 3.12+). Sem Python válido, a
   página Executar avisa e só permite plugins que não são Python.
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

Plugins `community` só rodam depois de você revisar o código-fonte e confirmar. Revise antes de
executar: o plugin roda com as suas permissões.

## Inscrever o dispositivo (assistente)

Em **Conta › Cadastrar dispositivo…** informe a URL do dashboard (`:8443`), a URL da API
(`:9443`), um nome para o dispositivo, o token de inscrição (uso único, gerado por um
administrador) e, de preferência, a **impressão digital SHA-256 da CA** que o administrador
obtém com `audidash-server show-ca-fingerprint`.

- **Com impressão digital** (recomendado): o app baixa a CA do servidor, compara o SHA-256 e, se
  for diferente, **para antes de enviar o token** ("possível interceptação"). Se conferir, o
  token só trafega por TLS verificado com essa CA.
- **Sem impressão digital** (primeiro contato inseguro): o app mostra a impressão digital que
  recebeu e exige que você marque a confirmação de que a conferiu com o administrador. Se ninguém
  comparar, um atacante na rede durante o primeiro contato pode capturar o token e inscrever o
  próprio dispositivo no seu lugar. Use só em rede que você controla.

Ao final, a chave e o certificado do dispositivo e a CA ficam na pasta de configuração.

## Login

**Conta › Entrar…**: usuário, senha e o código TOTP de 6 dígitos. O estado da sessão aparece na
Conta ("Sessão expirada ou não iniciada — faça login" quando é preciso entrar de novo). Depois do
login, **Sincronizar plugins verificados** atualiza a lista de hashes `verified` do servidor.

## Executar e cancelar

1. Em **Executar**, escolha o plugin, o alvo (ativo do servidor ou digitado) e os parâmetros.
2. O app mostra as **permissões** do plugin e pede confirmação; para `community`, a revisão do
   código vem antes.
3. "Executar" inicia; "Cancelar" encerra o plugin e todos os seus processos filhos.
4. Marque "Enviar ao servidor" para enviar o resultado (exige login).

Credenciais pedidas por plugins são usadas só naquela execução e não vão para o histórico.

## Resultados, histórico e exportação

**Resultados** lista as **últimas 50 execuções** com pontuação e achados (já sanitizados).
"Exportar JSON" grava o resultado em um arquivo que você escolhe; "Reenviar" tenta o envio de
novo (marca a execução como enviada); "Limpar histórico" apaga os arquivos locais.

## Onde ficam os arquivos

Pasta de configuração (`audidash` em `%LOCALAPPDATA%` no Windows, `~/.config` no Linux,
`~/Library/Application Support` no macOS), com permissão restrita ao usuário (em POSIX; no
Windows valem as permissões da pasta do perfil):

| Arquivo | Conteúdo |
|---|---|
| `device.key`, `device.crt`, `ca.crt` | Chave privada do dispositivo, certificado e CA fixada |
| `token.json` | Token de sessão (expira) |
| `verified.json` | Cache dos hashes de plugins verificados |
| `history/` | Uma execução por arquivo JSON (sem credenciais) |
| `logs/desktop.log` | Log rotativo (1 MiB x 3), com mascaramento |

As preferências (diretório de plugins, Python, tema) ficam no armazenamento de configurações do
Qt do sistema.

## Problemas comuns

- **"Python não encontrado" / só plugins que não são Python**: instale Python 3.12+ e use
  Conta › Configurações › Detectar/Escolher. Python mais antigo é recusado.
- **Sessão expirada**: faça login de novo (o token e a sessão têm validade curta).
- **Impressão digital diferente**: o token não foi enviado. Confirme o valor com o
  administrador; se continuar diferente, não prossiga (pode ser interceptação ou outro servidor).
- **SmartScreen (Windows)**: "Mais informações" › "Executar assim mesmo", depois de conferir o
  hash.
- **Gatekeeper (macOS, só Apple Silicon)**: botão direito › Abrir, ou
  `xattr -dr com.apple.quarantine <pasta>`.
- Logs: `logs/desktop.log` na pasta de configuração (segredos são mascarados, mas revise antes de
  compartilhar).
