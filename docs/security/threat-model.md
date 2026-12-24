# Modelo de ameaças

> *EN: STRIDE threat model of the whole project. Details and limits of each control, in English and
> Portuguese, are in [SECURITY.md](../../SECURITY.md); the requirement-by-requirement check is in
> [asvs.md](asvs.md).*

Projeto estudantil, sem auditoria de terceiros. Este documento reúne o que cada parte protege,
contra quem e o que **continua em aberto**. Ele é revisto a cada marco que muda uma fronteira.

## Partes e fronteiras de confiança

```text
 analista                                    servidor (Docker)
+---------------------------+   mTLS 9443   +-------+  segredo  +----------+  senha  +-------+
| CLI / desktop             | ------------> | proxy | --------> | servidor | ------> | banco |
|   └ sandbox: plugin ──────┼─> alvo        +-------+           +----------+         +-------+
+---------------------------+                  ^  TLS 8443           |  TLS
          | TLS / SSH                          |                     v
          v                                navegador        SSO, webhook, e-mail
   alvos e APIs de nuvem
```

A inscrição de um computador novo é a exceção: ele ainda não tem certificado, então usa a porta 8443
com TLS, a impressão digital da CA e um convite de uso único.

| # | Fronteira | O que protege | Quem está do outro lado |
|---|---|---|---|
| F1 | Navegador e proxy (8443) | TLS, sessão com senha e TOTP (ou SSO), CSRF | Usuários do painel; computador ainda não inscrito |
| F2 | CLI ou desktop e proxy (9443) | TLS mútuo, token preso ao dispositivo | Dispositivos inscritos |
| F3 | Proxy e servidor | Rede interna e segredo compartilhado, sem TLS | Só o proxy |
| F4 | Servidor e banco | Rede interna e senha, sem TLS; o servidor não altera a auditoria nem a estrutura | Só o servidor |
| F5 | Computador do analista e plugin | Sandbox do sistema, catálogo assinado | Código de terceiros |
| F6 | Computador do analista e alvo | Chave de host SSH, TLS, endereço fixado | Alvo possivelmente comprometido |
| F7 | Servidor e serviços externos | TLS verificado, bloqueio de rede interna | SSO, webhook, e-mail |
| F8 | Projeto e quem instala | Hashes fixos, procedência Sigstore, SBOM | Dependências e GitHub |

## De quem nos defendemos

- **Alguém na rede**, que lê ou altera o tráfego.
- **Usuário com pouco privilégio** no painel, que tenta ler ou mudar o que não pode.
- **Dispositivo roubado ou cliente adulterado**, que envia dados falsos ou sensíveis.
- **Plugin malicioso** da comunidade.
- **Alvo comprometido**, que responde com dados hostis.
- **Servidor comprometido**, que tenta atingir o computador do analista.
- **Dependência adulterada** na cadeia de suprimentos.

**Fora do escopo:** computador do analista já comprometido, administrador do servidor ou do Docker
mal-intencionado e ataques físicos.

## Dados e classificação

| Nível | Dados | Onde ficam | Proteção |
|---|---|---|---|
| Secreto | Senhas de alvos, chaves de nuvem | Chaveiro do sistema do analista | Nunca vão ao servidor, a logs ou à linha de comando |
| Secreto | Chave do servidor, senha do banco, chave da CA | Volume privado do servidor | Arquivos só do dono; a chave da CA tem senha |
| Secreto | Segredo TOTP, destino dos alertas | Banco | Cifrados com chave guardada fora do banco |
| Secreto | Senhas do painel | Banco | Só o hash Argon2id |
| Secreto | Tokens de sessão e da API, convites, códigos | Banco | Só o hash SHA-256; prazo curto |
| Confidencial | Achados, ativos e endereços | Banco | Acesso por perfil; segredos e dados pessoais removidos antes de gravar |
| Pessoal | Nome de usuário, endereço IP | Banco e auditoria | Só o administrador vê a auditoria |
| Público | Código, catálogo, documentação | GitHub | Assinatura e hashes |

O disco do servidor **não** é cifrado pelo projeto: quem opera deve usar a cifragem do sistema.

## Ameaças por categoria (STRIDE)

Cada linha tem um teste que ataca o controle, ou o motivo de não haver um, em
[threats.toml](../../security/threats.toml). O CI falha se uma ameaça ficar sem resposta ou se um teste
citado deixar de existir. Isso prova que os controles funcionam como descrito; não prova que não haja
outra ameaça.

### Falsificar identidade

| Ameaça | Controle | O que sobra |
|---|---|---|
| Adivinhar senhas (F1) | Argon2id, TOTP, limite por IP, bloqueio após 5 erros | O limite por IP é em memória e zera ao reiniciar |
| Entrar pelo SSO sem segundo fator (F1, F7) | O provedor precisa confirmar o segundo fator (`amr` ou `acr`); sessão de no máximo 8 h | Se o administrador desligar a exigência, fica registrado em cada login |
| Roubar a sessão (F1) | Cookie `__Host-`, HttpOnly, SameSite=Strict; 30 min parada, 12 h no total | Quem tem a sessão a usa até ela ser encerrada, mas ações críticas pedem o código de novo; a pessoa vê e encerra as próprias sessões |
| Fingir ser um dispositivo (F2, F3) | TLS mútuo; cabeçalhos do proxy só valem com o segredo | Quem estiver na rede interna **e** souber o segredo consegue |
| Criar o primeiro administrador antes do dono | Código que só quem opera o servidor lê | Nada relevante |
| Servidor falso na inscrição (F2) | Impressão digital da CA conferida antes do token | Sem o convite, depende de comparar a impressão à mão |
| Alvo falso (F6) | Chave de host confirmada; chave trocada é recusada | O primeiro contato depende da conferência humana |

### Adulterar

| Ameaça | Controle | O que sobra |
|---|---|---|
| Alterar um plugin (F5) | Hash por arquivo e catálogo assinado | Plugins da comunidade dependem da revisão de quem instala. Um catálogo antigo, também assinado, continua válido: atualize o app para ter os plugins corrigidos |
| Alterar uma dependência (F8) | Versões, actions e imagens fixas por hash; varreduras a cada mudança | Uma falha ainda desconhecida |
| Trocar o instalador (F8) | Procedência Sigstore e SHA-256 | Sem assinatura de código do Windows e da Apple |
| Injetar SQL, HTML ou comandos | Parâmetros, escape automático, CSP, sem shell | Falhas ainda desconhecidas; ZAP, Semgrep e CodeQL a cada mudança |
| Enviar achados falsos (F2) | Dispositivo e usuário registrados em cada envio | Um analista autorizado pode mentir |

### Negar o que fez

| Ameaça | Controle | O que sobra |
|---|---|---|
| Negar uma ação | Auditoria com usuário, dispositivo e horário, inclusive acessos negados e quem abriu cada achado | A lista de achados e as outras páginas não são registradas |
| Apagar rastros no banco | Entradas encadeadas por hash, seladas com chave fora do banco; âncora diária em arquivo | Registros feitos depois da última âncora podem ser cortados do fim |

### Expor informação

| Ameaça | Controle | O que sobra |
|---|---|---|
| Segredo ou dado pessoal num achado | Limpeza no cliente **e** no servidor, com teste de vazamento | Senha solta em texto livre, sem um rótulo como `password=`, pode passar |
| Dados deixados no navegador | Páginas sem cache, nada no armazenamento local | Os filtros ficam no histórico, como parte do endereço |
| Plugin ler arquivos do analista (F5) | Sandbox em Windows, Linux e macOS | Só com Landlock, o chaveiro do Linux fica acessível, e o app avisa |
| Servidor usado para alcançar a rede interna (F7) | Webhook só HTTPS e, por padrão, nunca para endereço privado | Qualquer endereço público é aceito |
| Ler o tráfego interno (F3, F4) | Rede interna do Docker, sem portas publicadas | Não há TLS dentro do Docker |

### Derrubar o serviço

| Ameaça | Controle | O que sobra |
|---|---|---|
| Envio enorme | Limite de 5 MB e páginas de 50 itens | Não há limite de envios por dispositivo |
| Bloquear um administrador conhecido errando a senha dele | O bloqueio é temporário (15 min); limite por IP | Quem insistir a cada 15 minutos mantém a conta bloqueada |
| Encher a auditoria com acessos negados | Um registro por usuário e rota a cada 15 minutos | Nada relevante |
| Plugin travado ou guloso (F5) | Tempo limite e encerramento do processo | CPU, memória e rede não têm limite |

### Ganhar privilégio

| Ameaça | Controle | O que sobra |
|---|---|---|
| Usuário comum virar administrador | Perfil conferido no servidor em toda rota; ações críticas pedem o código de novo | Nos 5 minutos depois de uma confirmação, quem tiver a sessão não precisa do código |
| Conta esquecida ou senha conhecida por outro | O administrador desativa na hora; cada pessoa troca a própria senha, e a inicial é trocada no primeiro acesso | Quem confere a identidade de quem pede a reposição é o administrador |
| Servidor comprometido atacar o analista | Endereço de cada ativo fixado localmente, também para plugins locais: se o servidor o trocar, a CLI recusa e o app avisa; texto sempre puro | O primeiro endereço e o nome exibido vêm do servidor |
| Sair do contêiner | Sem root, sem capacidades, sistema só de leitura | Falhas do Docker ou do sistema |
| Token de nuvem com poder demais (F6) | Tokens temporários e só chamadas de leitura | O limite real é a permissão dada à identidade |

## Riscos aceitos e próximos passos

As lacunas estão numeradas em [asvs.md](asvs.md), na seção "O que falta". As mais importantes:

1. envio contínuo da auditoria para fora do servidor (hoje, só exportação por comando);

### OpenSSF Scorecard: o que fica abaixo da nota

| Verificação | Por que aparece | O que fazemos |
|---|---|---|
| Code-Review | Ninguém além do mantenedor aprova as mudanças: o projeto é de uma pessoa | CI obrigatório e análise automática (CodeQL e Semgrep) em cada PR; **não substitui** outra pessoa |
| Maintained | O repositório tem menos de 90 dias | Só o tempo resolve |
| CII-Best-Practices | O selo exige um cadastro do mantenedor em bestpractices.dev | Opcional; não muda a segurança do código |
| Fuzzing | O Scorecard não reconhece o Hypothesis | Entradas aleatórias a cada mudança (`test_fuzz*.py`) |
| Pinned-Dependencies | O contêiner de teste do laboratório parte da imagem que acabou de ser construída | As outras imagens e os pacotes Python são fixados por hash |
