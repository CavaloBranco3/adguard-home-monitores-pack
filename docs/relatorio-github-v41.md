# Relatório para o GitHub — monitores no dashboard do AdGuard Home (v41)

**Estado:** preparado, **ainda não postado**. Nada foi enviado ao GitHub,
nenhum repositório foi criado e nenhum comentário foi publicado.

**Crédito:** ideia, requisitos e teste real de **CavaloBranco3**, junto com
**Muse (assistente de IA)**, que ajudou a escrever o protótipo de referência.
Não foi criado do zero por uma pessoa só.

## O que foi alterado no painel (protótipo local funcionando)

Tudo abaixo roda hoje numa instalação real de casa, como camada por fora
(proxy leve na frente do painel oficial), sem tocar no DNS, nas listas ou
no login do AdGuard Home:

1. **Card Processador** — gráfico de 1 em 1 segundo com três linhas:
   uso do AdGuard, uso do servidor e **temperatura** (valor grande em
   laranja na legenda, no tamanho da fonte do valor da Memória RAM).
   Embaixo: porcentagens e linha de núcleos/mín/máx da sessão, números
   em branco/cor cheia. Temperatura lida do sysfs do Linux quando o
   sensor existe; sem sensor, mostra "—" em vez de inventar número.
2. **Card Memória RAM** — consumo do AdGuard e total do servidor,
   gráfico de 1 em 1 segundo.
3. **Cards DNS 1 e DNS 2** — tráfego de **entrada e saída separado por
   endereço DNS**, com legenda ■ entrada ■ saída, taxa atual, total
   acumulado e gráfico de 1 em 1 segundo. Os endereços são **detectados
   automaticamente** da configuração real (container/`bind_hosts`/sockets),
   ninguém digita IP na mão. Medição por endereço de verdade, com prova
   de isolamento entre os dois.
4. **Alteração de card** — categoria nova em Configurações, após o DHCP,
   para ajustar largura e altura de cada um dos 8 cards separadamente,
   com limites seguros, salvar no servidor (vale em qualquer navegador)
   e voltar ao padrão.
5. **Detalhes de acabamento pedidos no teste real:** gráficos com altura
   e escala fixas (só as linhas mexem, nada estica/encolhe), histórico
   de 6 minutos que sobrevive a restart, medidores só na página inicial
   (não vazam para Clientes nem outras telas), números brancos nos
   subtextos e totais, temperatura só no card Processador.
6. **Leveza medida:** amostragem de 1 em 1 segundo com leituras leves
   (cgroup, /proc, sysfs, contadores) — consumo do proxy medido em
   **0,40% de um núcleo**, praticamente igual ao de antes.
7. **Privacidade/segurança:** métricas só com sessão válida, só números
   agregados — nenhum domínio consultado, nenhum cliente e nenhum dado
   pessoal é exposto pelos cards. Upstream da instalação de teste é
   DNS-over-HTTPS público (Cloudflare/Google), citado só como contexto.

## Pacotes preparados

- **Pack completo** (instala AdGuard Home + monitores numa máquina nova):
  `adguard-home-plus-pack.zip` + script de instalação.
- **Pack complementar "Só os monitores"** (adiciona só os gráficos num
  AdGuard Home oficial já existente, sem reinstalar nem apagar nada):
  `adguard-home-monitores-pack.zip` + script de instalação, com backup
  antes, rollback em falha e desinstalador que restaura o original.
- **Código de referência + mapa de onde inserir no repositório oficial:**
  pasta `codigo-referencia/` e `relatorio-onde-inserir-codigo.md`.

Varredura feita nos packs: nenhum IP da rede da casa, nenhum dado pessoal
e nenhum segredo — só o crédito CavaloBranco3 + Muse e IPs de exemplo
fictícios na documentação.

**Limitação honesta:** os packs ainda não foram testados instalando de
verdade numa segunda máquina (só testes locais e simulação). É protótipo
de referência para os mantenedores avaliarem e, se quiserem, portarem
nativamente — não é código pronto para colar no core.

## Estratégia no GitHub (sem duplicar)

1. **Issue #7692** ("Suggestion -> System Performance Metrics in AdGuard
   Home", pedido de 2025 de CPU/memória/temperatura): apoiar e comentar
   mostrando o protótipo funcionando — texto pronto abaixo, em inglês.
2. **Pedido novo** só com o que não existe: tráfego entrada/saída por
   endereço DNS + tamanho ajustável dos cards (texto em
   `proposta-final-sem-duplicar.md`, Parte 2).
3. Print do dashboard, se anexar: **ocultar IPs locais** (cobrir com
   símbolo), ocultar principais domínios consultados e principais
   clientes (nomes e IPs; no máximo metade do IP). DNS de upstream
   público (Cloudflare/Google) pode aparecer. Títulos DNS 1/DNS 2 ficam
   como detecção automática, sem endereço real.
4. Postar somente após aprovação final do CavaloBranco3.

---

## Comentário pronto para a issue #7692 (inglês)

> I would also find this very useful. I run AdGuard Home on a small home
> server and used to need a separate monitoring page just to check CPU,
> memory and temperature.
>
> To test the idea, we built a local reference prototype on a real home
> setup and have been using it daily. It adds optional cards to the
> dashboard, in the same style as the existing ones:
>
> - **Processor** — a live chart updating every second with AdGuard CPU,
>   host CPU and **temperature** (current value highlighted in the
>   legend, chart line, core range and session min/max below), read from
>   Linux sysfs where the platform exposes a sensor, and omitted instead
>   of inventing a number where it does not;
> - **Memory** — AdGuard usage and host total, chart updating every
>   second;
> - plus, beyond this request, per-DNS-address incoming/outgoing traffic
>   cards with automatically detected listening addresses, and adjustable
>   dashboard card sizes (I will open a separate request for those so
>   this one stays focused).
>
> A few details that mattered in real use: fixed chart height and scale
> so only the lines move, a 6-minute history that survives restarts,
> white/full-color numbers for readability, and very light sampling —
> measured at about 0.4% of one CPU core with 1-second updates. Metrics
> require a valid session and expose only aggregated numbers, never
> queried domains or clients.
>
> This is only a local workaround/reference (a small proxy in front of
> the official panel), not native support, so I am sharing it here to
> support this request and show the idea is practical. A reference
> package and an implementation map of where this could fit in this
> repository are available if the maintainers would like to see them.
>
> Credit: idea, requirements and real-world testing by CavaloBranco3,
> together with Muse (AI assistant), which helped write the reference
> prototype code. This was not created from scratch by one person alone.
>
> Thank you for considering it, and thank you for AdGuard Home.
