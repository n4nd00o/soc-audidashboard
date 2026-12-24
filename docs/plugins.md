# Escrevendo plugins (PT-BR)

[English version](plugins.en.md)

O SOC AudiDashboard é um projeto de portfólio de estudante. Use plugins **somente em infraestrutura que você tem autorização para auditar**. O projeto é alinhado com (não certificado para) ISO 27001/27002 e LGPD.

Um plugin é um programa pequeno que recebe um alvo pela entrada padrão (stdin), faz as verificações e imprime os achados em JSON na saída padrão (stdout). Pode ser escrito em Python, PowerShell ou Bash.

## Estrutura de diretórios

```
plugins/
  meu-plugin/
    plugin.yaml      # manifesto (obrigatório)
    run.py           # ponto de entrada (qualquer arquivo listado em `files`)
    helpers/...      # módulos extras opcionais (importáveis pelo entrypoint), devem constar em `files`
```

Todo arquivo necessário ao plugin deve constar em `files` com o hash sha256. O runner copia os arquivos para um diretório temporário, confere os hashes da cópia e só então executa.

## Referência do `plugin.yaml`

| Campo | Tipo | Regras |
|---|---|---|
| `id` | string | `^[a-z0-9][a-z0-9-]{2,63}$` |
| `name` | string | não vazio |
| `version` | string | SemVer (`0.1.0`) |
| `author` | string | não vazio |
| `license` | string | não vazio (ex.: `Apache-2.0`) |
| `description` | string | não vazio |
| `runtime` | enum | `python`, `powershell` ou `bash` |
| `execution` | enum | `local` ou `remote`. Veja a seção "Plugins remotos". |
| `entrypoint` | string | caminho POSIX relativo (sem `..`, sem unidade, sem `\`), deve estar em `files` |
| `files` | mapa | caminho relativo -> sha256 em hex (64 caracteres minúsculos) |
| `targets` | lista | ao menos um de `linux`, `windows`, `aws`, `azure`, `gcp`, `m365`, `network`, `web`, `local` |
| `connection` | enum | `ssh`, `winrm`, `cloud_api`, `network`, `local` |
| `permissions` | lista | ao menos um item descrevendo o que o plugin precisa (ex.: `read-only`) |
| `references` | lista | links opcionais (normas, documentação) |
| `parameters` | mapa | opcional; cada chave aponta para `{type, default, description}`, com `type` entre `string`, `integer`, `boolean`, `list` |

Campos desconhecidos são rejeitados. **Não existe** campo `trust` (veja os níveis de confiança abaixo).

```yaml
id: demo-plugin
name: Plugin de demonstração
version: 0.1.0
author: Seu Nome
license: Apache-2.0
description: Plugin de exemplo
runtime: python
execution: local
entrypoint: run.py
files:
  run.py: "<sha256 de run.py>"
targets: [local]
connection: local
permissions: [read-only]
parameters:
  max_items:
    type: integer
    default: 10
    description: Máximo de itens a verificar
```

## Entrada (stdin)

O plugin recebe um único objeto JSON no stdin:

```json
{
  "target": "host-01",
  "target_type": "linux",
  "parameters": {"max_items": 10},
  "credentials": {"password": "..."}
}
```

`credentials` fica vazio quando o plugin não precisa de credenciais. As credenciais são entregues **somente** pelo stdin: nunca por argv, nunca por variáveis de ambiente.

## Saída (stdout)

Imprima exatamente um objeto JSON e mais nada no stdout:

```json
{
  "findings": [
    {
      "id": "DEMO-1",
      "title": "Título curto",
      "severity": "medium",
      "category": "misconfiguration",
      "target": "host-01",
      "evidence": "o que foi observado",
      "recommendation": "como corrigir",
      "references": ["https://example.org/doc"],
      "item_key": "chave-estavel-opcional"
    }
  ],
  "warnings": ["verificações que não puderam rodar"]
}
```

| Campo | Regras |
|---|---|
| `id` | `^[A-Z0-9][A-Z0-9_-]{1,63}$` |
| `title` | 1 a 200 caracteres |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `category` | `misconfiguration`, `vulnerability`, `suspicious`, `compliance` |
| `target` | o alvo auditado (copie da entrada) |
| `evidence`, `recommendation` | texto |
| `references` | lista de strings (máx. 50, cada uma com até 200 caracteres) |
| `item_key` | opcional, máx. 255 caracteres; diferencia vários achados com o mesmo `id` no mesmo alvo (ex.: um caminho de arquivo) |

Saída inválida faz a execução falhar. O runner sanitiza as evidências (strings parecidas com segredos são removidas) e limita o tamanho; `references` e `item_key` também são mascarados (um `item_key` mascarado gera um aviso na execução), e o `target` de cada achado passa a ser o alvo da execução. Use o stderr para diagnóstico; saia com código diferente de zero em erros fatais.

O runner executa o plugin com ambiente limpo, diretório de trabalho temporário, timeout e limite de tamanho do stdout.

## Exemplo: Python (com o SDK)

O `audidash_sdk` usa apenas a biblioteca padrão e é tornado importável pelo runner. Plugins Python rodam com `-I -S`: **somente a biblioteca padrão e o `audidash_sdk` são importáveis** (não `audidash_core`, `pydantic` etc.).

```python
from typing import Any

from audidash_sdk import Reporter, run


def main(data: dict[str, Any], report: Reporter) -> None:
    limit = int(data["parameters"].get("max_items", 10))
    if limit > 5:
        report.add(
            id="DEMO-1",
            title="Limite acima do valor recomendado",
            severity="low",
            category="compliance",
            evidence=f"max_items={limit}",
            recommendation="Use 5 ou menos.",
        )
    report.warn("aviso de exemplo")


run(main)
```

API do SDK: `read_input() -> dict`, `Reporter.add(id, title, severity, category, evidence="", recommendation="", references=None, item_key=None)` (levanta `ValueError` para severidade ou categoria desconhecida), `Reporter.warn(msg)`, `Reporter.emit()`, `run(main)`. O `run` preenche `target` a partir da entrada, imprime o JSON e, em exceção não tratada, escreve `Tipo: mensagem` no stderr e sai com código 1.

## Exemplo: PowerShell

Plugins PowerShell e Bash imprimem o JSON por conta própria. Use `execution: local` por enquanto.

```powershell
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$findings = @()
if ($payload.target -eq 'host-01') {
    $findings += @{
        id = 'DEMO-PS-1'; title = 'Achado de exemplo'; severity = 'info'
        category = 'compliance'; target = $payload.target
        evidence = 'demo'; recommendation = 'nenhuma'
        references = @(); item_key = $null
    }
}
$out = [ordered]@{ findings = @($findings); warnings = @() }
ConvertTo-Json -InputObject $out -Depth 5 -Compress
```

`ConvertTo-Json -InputObject` mantém `findings` como array mesmo com um único elemento.

## Exemplo: Bash

```bash
#!/usr/bin/env bash
set -euo pipefail
payload="$(cat)"
target="$(printf '%s' "$payload" | python3 -c 'import json,sys; print(json.load(sys.stdin)["target"])')"
printf '{"findings":[{"id":"DEMO-SH-1","title":"Achado de exemplo","severity":"info","category":"compliance","target":"%s","evidence":"demo","recommendation":"nenhuma","references":[],"item_key":null}],"warnings":[]}\n' "$target"
```

Cuidado ao inserir dados da entrada no JSON manualmente; prefira uma ferramenta que faça o escape (`jq`, `python3`).

## Plugins remotos (`execution: remote`)

O script **roda no alvo**, enviado pelo stdin da sessão, e não é gravado em disco. Combinações aceitas: `connection: ssh` com `runtime: bash`, ou `connection: winrm` com `runtime: powershell`. Referência:

- **Bash (SSH):** o executor roda `[sudo -n ]bash --noprofile --norc -c '<prelúdio fixo>'`. O stdin é uma linha com o payload em base64, seguida do script. Dentro do script o payload está em `$AUDIDASH_PAYLOAD_B64` (decodifique com `printf %s "$AUDIDASH_PAYLOAD_B64" | base64 -d`). Escreva **um** documento JSON no stdout e saia com status 0. O script não pode conter CR nem NUL.
- **PowerShell (WinRM):** o script começa com `param([string]$PayloadJson)` (o JSON chega como argumento, nunca concatenado ao texto) e escreve o JSON com `Write-Output`.
- **`privilege: user|root`** (padrão `user`): `root` só vale para SSH e usa `sudo -n`, ou seja, exige `NOPASSWD`. A senha do sudo nunca é enviada nem guardada. Sem privilégio, degrade para um achado `info` "verificação parcial (sem privilégio)" em vez de falhar.
  - **Nota de segurança:** `privilege: root` exige uma regra sudo NOPASSWD para o `bash`, e uma regra para `bash -c` é **equivalente a root** (executa qualquer comando como root). Recomende-a só para contas de auditoria dedicadas, usadas para mais nada, com a chave protegida. Para ambientes mais rígidos, aponte a regra do sudoers para um pequeno wrapper que confira o sha256 do script fixado (o hash em `files:` do manifesto) antes de executá-lo, em vez de liberar o `bash` diretamente.
- **`credentials`:** lista de nomes de credenciais que o plugin pode receber no payload (padrão vazio). Os segredos de login (`ssh_password`, `ssh_key`, `ssh_key_passphrase`, `winrm_password`) nunca vão para o plugin.
- Só leia o estado do alvo, nunca o altere. Os plugins `linux-*` e `windows-*` em `plugins/` são exemplos completos, com testes sobre saídas gravadas em `plugins/tests/fixtures/`.

### Campos do manifesto para execução remota

| Campo | Valores | Regra |
|---|---|---|
| `execution` | `local` (padrão) ou `remote` | `remote` exige um dos pares aceitos abaixo |
| `connection` | `ssh` ou `winrm` | `ssh` com `runtime: bash`; `winrm` com `runtime: powershell` |
| `privilege` | `user` (padrão) ou `root` | `root` só com `ssh`, via `sudo -n`; o usuário confirma antes |
| `credentials` | lista de nomes (padrão vazia) | Só os nomes listados vão no payload; os nomes de login são reservados |

```yaml
execution: remote
connection: ssh
runtime: bash
privilege: user
credentials: []
```

Os plugins da onda 1 não pedem credenciais armazenadas (`credentials: []`). Um plugin que precise de
um segredo declara o nome na lista; o valor chega no objeto `credentials` do payload, com o nome
como chave.

### Bash (SSH): o SDK e `ad_finding`

Todo plugin Bash começa com o bloco do SDK do shell, entre `# ---- audidash shell SDK` e
`# ---- end of the shell SDK ----`. O teste `test_shell_sdk_is_identical_in_every_plugin` exige que
o bloco seja idêntico em todos. Para cada achado use a função `ad_finding`:

```bash
ad_finding LNX-SSH-WEAK-MACS low misconfiguration "SSH habilita MACs fracos" \
  "Weak MACs enabled: $WEAK_MACS" \
  "Restrinja MACs aos algoritmos hmac-sha2." "$REFS"
```

Argumentos, em ordem: `id`, `severity` (`info`, `low`, `medium`, `high` ou `critical`),
`category`, `title`, `evidence`, `recommendation`, `refs` (separadas por `|`) e, opcionalmente, a
`item_key`. Título e recomendação são constantes do script; evidência e `item_key` vêm do alvo e
são reduzidas a ASCII imprimível. `ad_partial` gera o achado `info` "Verificação parcial (sem
privilégio)" e `ad_done` escreve o JSON final. Não existe uma função chamada `emit_finding`.

### PowerShell (WinRM): `param([string]$PayloadJson)`

O script começa com `param([string]$PayloadJson)` e escreve um único JSON com `Write-Output`. Como
no Bash, o bloco do SDK (entre `# ---- audidash PowerShell SDK` e
`# ---- end of the PowerShell SDK ----`) é verificado por teste. O JSON chega como parâmetro da
sessão PSRP, nunca concatenado ao texto do script. Use `$null = $PayloadJson` se o plugin não
precisar do payload, para evitar aviso de variável não usada.

### Fixtures de teste (somente para testes)

Os plugins leem a saída de comandos gravada, não o sistema, quando um harness de teste pede:

- **Bash:** `AUDIDASH_FIXTURE_MODE=1` e `AUDIDASH_FIXTURE_ROOT=<diretório>`. Com o modo ativo, os
  arquivos lidos ficam sob `AUDIDASH_FIXTURE_ROOT` em vez de `/`. `plugins/tests/bash_harness.py`
  define as duas variáveis; em execução normal o modo fica sem valor e o gancho é inerte.
- **PowerShell:** `AUDIDASH_FIXTURE_MODE=1` e `AUDIDASH_FIXTURE_DATA=<diretório>` (usado por
  `plugins/tests/windows/run-fixtures.ps1`). A pasta traz os dados coletados gravados em
  `plugins/tests/fixtures/windows/`.

Esses ganchos só valem com `AUDIDASH_FIXTURE_MODE=1`, que apenas os harnesses de teste definem.
Nunca os defina em uso real.

### Plugins da onda 1

| Plugin | Plataforma | Conexão, privilégio | Referências (CIS e ISO 27002:2022) |
|---|---|---|---|
| `linux-ssh-hardening` | Linux | ssh, user | CIS 5.2; 8.5, 8.9 |
| `linux-accounts-sudoers` | Linux | ssh, root | CIS 5.4, 6.2; 5.18, 8.2 |
| `linux-pending-updates` | Linux | ssh, user | CIS 1.9; 8.8 |
| `linux-listening-services` | Linux | ssh, user | CIS 2.2; 8.9, 8.20 |
| `linux-sensitive-file-perms` | Linux | ssh, user | CIS 6.1; 5.15, 8.3 |
| `linux-firewall` | Linux | ssh, root | CIS 3.5; 8.20, 8.22 |
| `windows-password-lockout-policy` | Windows | winrm, user | CIS 1.1, 1.2; 5.17, 8.5 |
| `windows-local-admins` | Windows | winrm, user | CIS 2.2; 5.18, 8.2 |
| `windows-defender-firewall` | Windows | winrm, user | CIS 9; 8.20, 8.22 |
| `windows-pending-updates` | Windows | winrm, user | CIS 18.10.92; 8.8 |
| `windows-smbv1-rdp-nla` | Windows | winrm, user | CIS 18.3, 18.10.57; 8.9, 8.20 |

Os 11 plugins estão no catálogo assinado (`plugins/index.json`) e aparecem como `official`.

## Plugins de nuvem (`connection: cloud_api`)

Plugins `python` locais auditam contas AWS, assinaturas Azure e projetos GCP por REST, só com
leitura. Eles usam apenas a stdlib e o `audidash-sdk` (`audidash_sdk.aws`, `.azure`, `.gcp`).

- **Manifesto:** `execution: local`, `connection: cloud_api`, `targets: [aws]`, `[azure]` ou
  `[gcp]` e `credentials` com os nomes efêmeros que o plugin precisa: `aws_session`,
  `azure_arm_token`, `azure_graph_token` (só para o Entra ID) ou `gcp_token`. Só esses nomes
  entram no payload (`credentials`, cada um como texto JSON).
- **Broker:** as chaves de longo prazo ficam no keyring e nunca chegam ao plugin. O broker do
  core as troca por credenciais de curta duração (STS, OAuth2, JWT de service account) antes da
  execução e confere o alvo fixado (conta, assinatura ou projeto). Se a conta não conferir, a
  execução é bloqueada.
- **Permissão negada:** o plugin não falha. Ele emite um achado `info` "Verificação parcial
  (permissão negada: ...)" e segue com o que pôde ler.
- **Evidências:** só ids e nomes, nunca políticas, segredos ou tokens.
- **Teste estático:** `plugins/tests/cloud/test_cloud_plugins_read_only.py` recusa qualquer
  chamada de escrita nos plugins de nuvem. A única exceção justificada é
  `GenerateCredentialReport`, que só atualiza o relatório de credenciais do IAM.

Permissões mínimas (contas dedicadas e somente leitura):

| Provedor | Permissões |
|---|---|
| AWS | uma role com a política gerenciada `SecurityAudit`, informada como `aws_role_arn`. Só com chaves de usuário (`sts:GetSessionToken`), a AWS recusa chamadas ao IAM: `aws-iam-mfa-and-keys` e `aws-root-account` ficam incompletos |
| Azure | `Reader` na assinatura, `Security Reader` para o Defender; Graph (aplicação): `AuditLog.Read.All` e `UserAuthenticationMethod.Read.All` |
| GCP | `roles/viewer` e `roles/iam.securityReviewer` |

| Plugin | Provedor | Verifica |
|---|---|---|
| `aws-s3-public-buckets` | AWS | bloqueio de acesso público, política e ACL públicas |
| `aws-iam-mfa-and-keys` | AWS | usuários sem MFA, chaves com mais de 90 dias ou sem uso |
| `aws-root-account` | AWS | MFA, chaves e uso recente do root |
| `aws-security-groups-open` | AWS | 0.0.0.0/0 e ::/0 em 22, 3389 e outras portas |
| `aws-cloudtrail` | AWS | trilha multirregião, validação de logs, KMS |
| `aws-ebs-rds-encryption` | AWS | criptografia padrão do EBS e do RDS |
| `azure-users-without-mfa` | Azure | usuários e administradores sem MFA (Graph) |
| `azure-storage-public` | Azure | blob público, HTTP e TLS antigo |
| `azure-nsg-open` | Azure | regras de entrada abertas à Internet |
| `azure-defender-plans` | Azure | planos do Defender no nível gratuito |
| `gcp-buckets-public` | GCP | buckets com allUsers/allAuthenticatedUsers |
| `gcp-service-account-keys` | GCP | chaves com mais de 90 dias e papéis de administrador |
| `gcp-firewall-open` | GCP | regras de entrada abertas em 22, 3389 ou todas as portas |

Limites e comportamento:

- O SDK recusa na AWS qualquer ação que não seja `Get*`, `List*`, `Describe*` ou
  `GenerateCredentialReport`. Isso evita erros, mas não contém um plugin malicioso: use uma
  identidade que só possa ler.
- Se uma região, bucket ou conta falhar, o plugin mostra o resto e cria um achado informativo
  `*-PARTIAL-CHECK` com o que faltou. Enquanto uma execução trouxer esse achado, o servidor não
  resolve sozinho os outros achados do plugin naquele ativo.
- Cada execução envia no máximo 500 achados, os mais graves primeiro. Só os primeiros 500 buckets
  e as primeiras 300 contas de serviço são avaliados.
- `azure-nsg-open` e `gcp-firewall-open` só ignoram uma regra aberta quando uma regra Deny de maior
  precedência a bloqueia por inteiro. Políticas de firewall hierárquicas e de rede do GCP não são
  lidas.
- `azure-users-without-mfa` exige licença Entra ID P1 ou P2 e mascara o e-mail (`j***@dominio`).
- Não são verificados: o bloqueio público do S3 no nível da conta, GovCloud e China.

Os testes rodam o script do plugin em um subprocesso com `AUDIDASH_FIXTURE_MODE=1` contra o
servidor HTTPS de fixtures (`plugins/tests/cloud/`). O job `aws-moto` do CI roda os plugins AWS
contra o `moto_server` (marcador `aws_moto`, só com `AUDIDASH_AWS_MOTO=1`). Os plugins de nuvem
entram no catálogo assinado depois que o mantenedor reassina o `index.json`.

## Níveis de confiança

Os plugins aparecem com um nível: `official`, `verified` ou `community`. O nível é **atribuído pelo catálogo**, nunca pelo manifesto: uma chave `trust` no `plugin.yaml` é rejeitada. O autor não consegue promover o próprio plugin.

A raiz de confiança (chave pública Ed25519 do catálogo) **nunca** é lida do diretório de plugins,
pois ele não é confiável: uma pasta clonada poderia trazer a própria chave e assinatura. A chave
é um recurso do pacote, `packages/audidash-core/src/audidash_core/keys/catalog.pub`, adicionado
pelo mantenedor na publicação. Sem ela, todo plugin é `community` e pede confirmação antes de
executar. `audidash plugins list --public-key CAMINHO` (a opção existe em `plugins list`,
`plugins show` e `run`) a substitui explicitamente (a CLI avisa que uma raiz de confiança
personalizada está em uso).

- `official`: id, versão, `files` e o sha256 dos bytes do `plugin.yaml` constam do índice
  assinado, e todo arquivo com hash continua íntegro.
- `verified`: o sha256 dos bytes do `plugin.yaml` está na lista de permissões **e** todo arquivo
  listado em `files` confere com o hash (o hash do manifesto fixa todo o código, não só o
  entrypoint).
- `community`: qualquer outro caso; a CLI mostra o código-fonte completo e pede confirmação.

Antes de toda execução a CLI mostra o resumo do manifesto (permissões, conexão, parâmetros). O
`plugin.yaml` revisado é fixado: se ele, ou qualquer arquivo com hash, mudar entre a revisão e a
execução, a execução é bloqueada (`status: blocked`, motivo `integrity: ...`).

## Calculando os hashes

Depois de qualquer edição, recalcule `files`. Com a CLI (`audidash plugins hash`, já disponível):

```
audidash plugins hash <dir>
```

Alternativamente, use Python:

```python
from pathlib import Path
from audidash_core.manifest import compute_hashes

print(compute_hashes(Path("plugins/meu-plugin"), ["run.py"]))
```

Cole o resultado em `files` no `plugin.yaml`. Qualquer alteração em um arquivo listado sem atualizar o hash faz a execução falhar com erro de integridade.

## Regras de segurança

- Não abra conexões de rede além do alvo informado.
- Credenciais chegam só pelo stdin. Nunca em argv ou variáveis de ambiente, e nunca as imprima, registre ou grave em achados, avisos ou stderr.
- Não modifique o sistema auditado; peça só as permissões necessárias e liste-as em `permissions`.
- Não escreva fora do seu diretório de trabalho temporário.
- O plugin local roda isolado (AppContainer no Windows, bubblewrap ou Landlock no Linux, `sandbox-exec` no macOS): lê só a própria cópia, o SDK e o interpretador, escreve só na pasta temporária (`TEMP`/`HOME`) e usa a rede. Não leia arquivos do usuário: a leitura é negada. No Windows o dispositivo `NUL` pode ser negado (use pipes em vez de `subprocess.DEVNULL`). Alvos em 127.0.0.1 precisam de `audidash sandbox allow-loopback` (uma vez, como administrador). Onde não há isolamento, plugins `community` não rodam. Detalhes no [SECURITY.md](../SECURITY.md#plugin-isolation--isolamento-de-plugins).
- Não baixe nem execute código em tempo de execução.
- Mantenha as evidências mínimas: sem segredos nem dados pessoais.

## Uso ético

Audite apenas sistemas seus ou com autorização expressa e por escrito. Varreduras não autorizadas podem ser ilegais. Este é um projeto de estudante, fornecido sem garantia; é alinhado com, e não certificado para, ISO 27001/27002 e LGPD.
