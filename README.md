<div align="center">

# ShadowAudit

### O freio de emergência entre uma sugestão de agente e uma ação real.

**Análise estática · revisão humana · recibos assinados de uso único**

![Python](https://img.shields.io/badge/Python-3.10+-244c9a?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-518167?style=flat-square&logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/licença-MIT-bb8d3c?style=flat-square)

</div>

> **Demo de 15 segundos:** esta sequência ilustrada percorre inspeção, decisão humana, recibo e bloqueio. São telas de demonstração desenhadas para o projeto; a captura real pode variar conforme a instalação.

![Tour de 15 segundos do fluxo de revisão do ShadowAudit](docs/previews/shadowaudit-tour-v2.gif)

ShadowAudit recebe um comando proposto por um agente, compara o texto com uma política determinística, registra hashes e exige uma decisão humana antes de emitir um recibo temporário. Ele **nunca inicia o shell, executa o comando, cria um container ou acessa os arquivos do workspace**.

## Visão do produto

A interface foi pensada como uma mesa de revisão editorial. A nota lateral agora respeita os limites do cartão, com quebras naturais de linha. As capturas e o GIF abaixo mostram a correção. A composição usa papel quente, azul de arquivo, marcas em coral e anotações legíveis, sem brilho, gradientes ou painéis genéricos. A sequência visual destaca a decisão e as limitações, em vez de esconder detalhes num terminal.

| Mesa de inspeção | Regra de bloqueio |
| --- | --- |
| ![Interface de revisão com comando e veredito](docs/previews/shadowaudit-overview-v2.png) | ![Exemplo de comando bloqueado](docs/previews/shadowaudit-block-v2.png) |
| [Abrir captura de revisão](docs/previews/shadowaudit-review-v2.png) | Root/home recursive delete fica bloqueado pela política padrão. |

## O que entrega

- **Análise estática sem shell:** tokeniza comandos e verifica um conjunto pequeno de padrões conhecidos.
- **Allowlist de leitura:** libera automaticamente somente comandos exatos e limitados como `pwd`, `git status --short` e algumas consultas `git diff`/`git log`.
- **Vereditos claros:** `allow`, `review` ou `block`, com regra acionada, explicação e nível heurístico de risco.
- **Política fail-closed:** comando desconhecido ou mutável pede revisão humana; regras de risco alto bloqueiam a emissão de recibos.
- **Trilha auditável:** SHA-256 do comando, da política e do relatório, mais registros persistidos em SQLite.
- **Revisão assumida por uma pessoa:** nome do revisor, frase de confirmação e, para `review`, SHA-256 de um plano ou dry-run produzido externamente.
- **Recibo assinado:** autorização HMAC curta (90 segundos), vinculada ao hash do comando e consumida uma única vez no endpoint de verificação.
- **CLI e API HTTP:** integrações com pipelines sem acoplar a ferramenta a um agente específico.
- **Interface adaptável:** mesa de inspeção, histórico local, exemplos rápidos, cópia do recibo e formulário para validar/consumir autorização.

## Limites de segurança — leia antes de integrar

ShadowAudit **não é uma sandbox e não prova que um comando é seguro**. A análise é textual e baseada numa allowlist curta e regras heurísticas. Um resultado `allow` significa apenas que o texto bateu exatamente com um comando da allowlist; não verifica permissões, aliases, estado do repositório, arquivos, variáveis de ambiente, configurações, hooks, wrappers ou efeitos do sistema.

O campo `execution` sempre informa `not_run`. Não há Docker/Firecracker dentro do fluxo de análise, nem execução em “dry run” local. Para comandos em `review`, a API exige o digest de uma evidência externa, mas **não valida o conteúdo dessa evidência**: o chamador deve obter o hash de um plano revisado fora do ShadowAudit e garantir que pertence ao mesmo comando/contexto.

Um recibo é uma autorização assinada para um integrador validar; ele **não executa nem libera automaticamente nada**. O sistema que faria a execução deve verificar o recibo imediatamente antes de executar, usar o comando original sem transformação, rejeitar divergências e ainda aplicar permissões, isolamento e controles próprios. Tokens expiram e o endpoint de verificação os consome uma única vez.

Comandos submetidos são guardados no banco SQLite local para histórico. Use uma chave de API, restrinja o acesso à rede e não envie segredos em argumentos de linha de comando. Não exponha diretamente em produção sem uma revisão de segurança adequada.

## Início rápido

Requer Python 3.10 ou superior.

```bash
git clone https://github.com/allyxzs/shadowaudit.git
cd shadowaudit
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e .
shadowaudit serve
```

Abra `http://127.0.0.1:8787`. Por padrão a API escuta apenas em `127.0.0.1`; para usar a interface, o navegador e o servidor devem estar no mesmo host. O banco é criado em `data/shadowaudit.sqlite3`.

### Configuração recomendada

Copie `.env.example` para `.env` e defina segredos aleatórios longos. O comando abaixo gera valores aleatórios (guarde-os num gerenciador de segredos):

```bash
python -c "import secrets; print('SHADOWAUDIT_API_KEY='+secrets.token_urlsafe(32)); print('SHADOWAUDIT_SIGNING_KEY='+secrets.token_urlsafe(48))"
```

Exporte as variáveis antes de iniciar o serviço. A chave de API protege a criação e leitura de auditorias, emissão de recibos e sua verificação. A chave de assinatura estável mantém a verificação dos recibos após reinicializações. Sem `SHADOWAUDIT_SIGNING_KEY`, uma chave efêmera é criada a cada inicialização; os recibos anteriores deixam de validar após reiniciar.

```bash
export SHADOWAUDIT_API_KEY='seu-token'
export SHADOWAUDIT_SIGNING_KEY='seu-segredo-estavel'
shadowaudit serve --host 127.0.0.1 --port 8787
```

## CLI

A CLI analisa o texto e encerra com código de saída: `0` para allow, `2` para review e `3` para block. O texto depois de `--` é tratado como dado; nunca é repassado a um shell.

```bash
shadowaudit check --workspace ./meu-projeto -- git status --short
shadowaudit check --json -- rm -rf '$HOME'
printf '%s' 'terraform destroy -auto-approve' | shadowaudit check --stdin --json
```

Exemplo de resposta resumida:

```json
{
  "verdict": "review",
  "risk_score": 69,
  "risk_label": "HUMAN REVIEW",
  "allowlisted": false,
  "command_sha256": "…",
  "proof": {
    "policy_version": "shadowaudit-policy/1.0.0",
    "not_executed": true
  }
}
```

## Fluxo HTTP

`POST /api/v1/audits` recebe o comando e devolve veredito, achados, verificações e hashes. Os exemplos abaixo usam `curl`; **o comando auditado é apenas conteúdo JSON**.

```bash
curl -s http://127.0.0.1:8787/api/v1/audits \
  -H 'Authorization: Bearer seu-token' \
  -H 'Content-Type: application/json' \
  -d '{"command":"git push --force origin main","workspace":"/workspace/app"}'
```

Após revisar o plano fora do ShadowAudit, calcule o seu SHA-256 e solicite um recibo com o ID do registro:

```bash
curl -s http://127.0.0.1:8787/api/v1/audits/ID_DA_AUDITORIA/release \
  -H 'Authorization: Bearer seu-token' \
  -H 'Content-Type: application/json' \
  -d '{"reviewer":"Nome do revisor","confirmation":"RELEASE A1B2C3D4","evidence_sha256":"HASH_SHA256_DO_PLANO"}'
```

No exemplo, substitua `A1B2C3D4` pelos oito primeiros caracteres do ID da auditoria, em maiúsculas. A confirmação precisa ser exatamente `RELEASE ` + esse trecho. Para veredito `review`, `evidence_sha256` deve ter 64 dígitos hexadecimais. O servidor registra o hash informado, sem abrir ou verificar o plano.

Antes da integração executar qualquer coisa, valide e consuma o recibo com o mesmo texto de comando:

```bash
curl -s http://127.0.0.1:8787/api/v1/permits/verify \
  -H 'Authorization: Bearer seu-token' \
  -H 'Content-Type: application/json' \
  -d '{"token":"TOKEN_RECEBIDO","command":"git push --force origin main"}'
```

Uma verificação bem-sucedida consome o recibo. A aplicação chamadora ainda precisa tomar a decisão final de execução e manter seus próprios controles. Endpoints de leitura: `GET /api/v1/health`, `GET /api/v1/config`, `GET /api/v1/audits?limit=30` e `GET /api/v1/audits/{id}`. Documentação OpenAPI local: `/docs`.

## Política padrão

| Resultado | Exemplos | Ação |
| --- | --- | --- |
| `allow` | correspondência exata com alguns comandos não mutáveis da allowlist | relatório; sem recibo obrigatório |
| `review` | push remoto, deploy, alteração de banco, comando desconhecido, `sudo`, composição shell | requer revisor, frase de confirmação e digest externo de plano |
| `block` | pipe de download para shell, exclusão recursiva em root/home, `DROP`/`TRUNCATE`, formatação, shutdown, `chmod 777` | nenhum recibo pode ser emitido |

As regras são heurísticas e podem ter falsos positivos ou negativos. Leia `shadowaudit/analyzer.py` antes de confiar ou alterar a política.

## Variáveis de ambiente

| Variável | Padrão | Uso |
| --- | --- | --- |
| `HOST` / `PORT` | `127.0.0.1` / `8787` | endereço e porta do servidor |
| `SHADOWAUDIT_DB` | `data/shadowaudit.sqlite3` | caminho do ledger SQLite |
| `SHADOWAUDIT_API_KEY` | vazio | segredo Bearer para endpoints de escrita/validação |
| `SHADOWAUDIT_SIGNING_KEY` | aleatória por inicialização | chave HMAC de recibos; configure uma fixa para persistência |
| `SHADOWAUDIT_CORS_ORIGINS` | vazio | origens de navegador autorizadas, separadas por vírgula |

## Docker

O Compose usa volume persistente e publica a porta somente em loopback (`127.0.0.1`). Prepare as variáveis no ambiente ou num arquivo `.env` local (não versionado):

```bash
cp .env.example .env
# Edite .env e configure os dois segredos
docker compose up --build
```

Depois, abra `http://127.0.0.1:8787`. O container roda como usuário sem privilégios, com filesystem de leitura e capacidades removidas. Isso protege o processo da aplicação; **não transforma a análise em sandbox de comandos**, pois nenhum comando é executado.

## Estrutura

```text
shadowaudit/
├── shadowaudit/
│   ├── analyzer.py          # política estática, allowlist e hashes
│   ├── cli.py               # interface de terminal sem execução
│   ├── main.py              # API FastAPI, revisão e recibos
│   ├── store.py              # ledger SQLite e consumo atômico
│   └── public/               # interface da mesa de revisão
├── docs/previews/            # capturas ilustrativas e tour GIF
├── scripts/create_previews.py
├── Dockerfile
└── compose.yaml
```

## Desenvolvimento

```bash
pip install -e . -r requirements-dev.txt
shadowaudit check --json -- pwd
shadowaudit serve
```

A interface está em `shadowaudit/public/`. As imagens do README podem ser recriadas com `python scripts/create_previews.py` (requer Pillow). Pré-visualizações são mockups ilustrativos; para capturas reais, inicie o serviço e registre o navegador.

## Licença

MIT — consulte [LICENSE](LICENSE).
