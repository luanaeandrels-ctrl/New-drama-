# SherBluss — Sequestro de BIAS (Cloudflare Live)

Este pacote contém o HTML integral do SherBluss com a tela Live separada e o Worker/D1 que executa a partida Live no servidor.

## O que está implementado

- Painel administrativo Live dentro do SherBluss, restrito ao UID principal `AwDFf16FsOg7u95ifzz8kvmJQIf2`.
- Quadro público separado, quadrado, ajustável por escala no painel privado e sem controles administrativos ou papéis secretos.
- Criação de 4 a 20 participantes, cinco cartas por participante.
- Versos alternados `verso1.png` a `verso4.png` servidos a partir de `jogos/jogo-1/`.
- Imagens de frente opcionais informadas no cadastro do participante.
- Papéis sorteados no Worker; a distribuição completa fica em `private_state` no D1.
- Leitura pública que retorna somente o tabuleiro e os acontecimentos permitidos.
- Validação no servidor de comandos, origem/alvo, cartas ativas, três ações por participante nas rodadas normais e uma ação por carta na fase final.
- Proteção policial, autodefesa automática ao ser atacado pelo ladrão, denúncia correta e marcação de suspeitos, realocação de papéis antes da fase final e classificação nas condições de encerramento descritas.
- Reinício da partida com novo sorteio, exclusivo da administração.

## Arquivos

- `src/index.js` — Worker e motor de regras Live.
- `schema.sql` — tabelas e índices D1.
- `wrangler.jsonc` — Worker `sherbluss-games` e banco D1 já criado.
- `package.json` — scripts e dependência Wrangler.
- `Index_SherBluss_Sequestro_BIAS_integrado_Cloudflare.html` — cópia do HTML atualizado. O mesmo arquivo também está na raiz deste pacote.
- `Firestore_Rules_SherBluss_com_Sequestro_BIAS.rules` — cópia das regras Firestore existentes, sem alteração.

## Preparar o repositório GitHub do Worker

1. Crie/abra o repositório `sherbluss-games`.
2. Envie **o conteúdo da pasta `sherbluss-games-worker` para a raiz** do repositório: `src/`, `schema.sql`, `wrangler.jsonc`, `package.json` e `README.md`.
3. No Cloudflare, conecte o repositório ao Worker `sherbluss-games`.
4. Build command: `npm install` (ou deixe sem build se o painel executar o deploy diretamente).
5. Deploy command: `npx wrangler deploy`.
6. Antes de testar, inicialize o D1 uma única vez, na raiz do projeto:

   ```bash
   npx wrangler d1 execute sherbluss-games-db --remote --file=schema.sql
   ```

7. Publique o Worker. A URL ficará no formato `https://sherbluss-games.<sua-conta>.workers.dev`.
8. No HTML, localize `const SB_GAME_WORKER_URL = '';` e coloque a URL do Worker entre as aspas. Essa é a única configuração de endereço necessária no HTML.
9. Publique o HTML atualizado na Vercel. A hospedagem do SherBluss continua na Vercel; o Cloudflare hospeda apenas o motor e o D1.
10. Confirme que `jogos/jogo-1/verso1.png`, `verso2.png`, `verso3.png`, `verso4.png` e `fundo.png` estão no repositório/site da Vercel nos caminhos previstos. Os arquivos de arte não são recriados nem substituídos por este pacote.

## Como cadastrar os participantes e as fotos da Live

Na aba **Participantes e chat** do painel privado, escolha a quantidade e cole uma linha por participante:

```text
Participante 1
Participante 2
Participante 3
Participante 4
```

Para vincular as cinco fotos de cada participante, use:

```text
Nome do participante | https://.../foto1.jpg, https://.../foto2.jpg, https://.../foto3.jpg, https://.../foto4.jpg, https://.../foto5.jpg
```

As URLs das fotos devem ser HTTPS ou caminhos relativos do próprio site. Sem URLs de frente, as cartas permanecem com o verso até serem reveladas.

## Comandos de rodada

Na aba **Controle das rodadas**, cole uma ação por linha:

```text
06 > 18 ataque
06 > 12 defesa
06 > 07 denúncia
```

- Rodada normal: cada participante ativo envia exatamente um ataque, uma defesa e uma denúncia. A mesma carta pode ser origem das três ações.
- Fase final (quatro cartas): cada carta ativa envia uma ação; se uma pessoa possuir duas cartas, envia duas linhas, uma por carta.
- O servidor rejeita alvos/origens inválidos, cartas eliminadas, autoalvo e rodadas com quantidade/tipos de ação incorretos.

## Verificação e limites conhecidos

- O JavaScript do Worker e os scripts inline do HTML passaram pela verificação sintática (`node --check`). O esquema SQL foi validado em SQLite local.
- A autenticação usa o token Firebase do usuário e valida assinatura, projeto, emissor e expiração; nenhum segredo de serviço Firebase é colocado no navegador.
- O quadro público não recebe o objeto `private_state` nem o mapa de papéis.
- **A integração do fluxo multiplayer de salas Firestore é separada do modo Live.** O pacote implementa a etapa Live e mantém o código de lobby existente; não declara o fluxo multiplayer completo nem uma partida real como testados.
- O teste final precisa ser feito após publicar o Worker, inicializar D1, preencher a URL no HTML e confirmar os caminhos das imagens no site.

## Infraestrutura existente

- Firebase project: `new-drama-e729b`.
- D1 database: `sherbluss-games-db`.
- D1 database ID: `ff72e31f-cebe-4abc-a92f-56dcc661b8d2`.
- Worker: `sherbluss-games`.
- Cloudflare Access: não é necessário para esta configuração.
