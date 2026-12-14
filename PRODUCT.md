# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Quem cuida da rede de uma casa ou de uma pequena empresa. Instala o Sentinel em um Linux que fica ligado o tempo todo (servidor, mini-PC ou Raspberry) e abre o painel para responder a uma pergunta: está tudo bem na minha rede, e se não está, o que eu faço agora?

## Product Purpose

Sentinel-RS observa a rede local, bloqueia o que é malicioso e mostra quem tentou entrar. Une em um único programa o monitor de rede (Sentinel) e as armadilhas para invasores (BlackHole Sentinel).

## Positioning

Monitor, DNS sinkhole, firewall e honeypots no mesmo binário em Rust: quem toca em uma armadilha pode ser barrado no firewall sem outro serviço no meio.

## Operating Context

- Produção em Linux com iptables; macOS só para desenvolvimento.
- Visitas curtas e ocasionais para conferir a rede, e visitas urgentes depois de um alerta.
- Precisa funcionar sem internet: a interface não depende de CDN.

## Capabilities and Constraints

- Rust, Axum, SQLite; interface em HTML, CSS e JavaScript puros, dentro do binário. Interface em inglês, português e espanhol.
- O bloqueio automático vem desligado. O painel mostra quem seria bloqueado e a pessoa ativa quando quiser.
- IPs confiáveis nunca são bloqueados automaticamente.
- Papéis: admin altera, viewer só consulta.

## Brand Commitments

Nome Sentinel-RS. O visual anterior (ciano e roxo neon, vidro) foi descartado a pedido do usuário.

## Evidence on Hand

Nenhum depoimento, cliente ou benchmark para citar. Dados de demonstração devem ser rotulados como tal.

## Product Principles

1. Primeiro a resposta, depois o detalhe.
2. Nunca mostrar como ativo algo que não está funcionando.
3. Toda ação de bloqueio é reversível e diz o que vai fazer.
4. Dado vindo de um invasor é sempre tratado como texto hostil.

## Accessibility & Inclusion

Uso por teclado, contraste AA, e estado nunca indicado só por cor.
