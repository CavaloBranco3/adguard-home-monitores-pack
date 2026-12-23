#!/usr/bin/env python3
"""Monitors add-on proxy: dashboard resource/traffic cards for AdGuard Home.

This is NOT a drop-in patch for the AdGuard Home Go/React codebase. It is a
small, standard-library-only Python reverse proxy installed in front of an
existing official AdGuard Home panel by the "Só os monitores" add-on pack:

* CPU and memory cards with live charts (the CPU chart also
  carries an orange temperature line with the current value in
  its legend, on its own fixed 0-100 °C scale so it does not
  flatten the CPU percentage lines; omitted without a sensor);
* server temperature only in the Processor card (legend,
  chart line and cores/min/max; Linux sysfs, omitted when
  no sensor); temperature refreshes every
  1 second from a lightweight sysfs cache, only on the
  dashboard; since the 1 s update, CPU/memory/DNS charts
  also refresh every 1 second (lightweight /proc, sysfs,
  container cgroup and nftables counter reads; docker
  stats only as a throttled fallback), with 360 history
  points over 6 minutes, disk persistence every 5 s,
  DNS rates smoothed over a rolling 5 s window and
  stable stepped chart scales with hysteresis;
* incoming/outgoing DNS traffic cards for every DNS listen address,
  discovered automatically (see dns_discovery.py);
* a Settings page to adjust dashboard card width/height per card;
* authenticated, aggregate-only metrics (no queried domains are exposed).

DNS listen addresses are discovered automatically: manual AGH_DNS_IPS
override first, then dns.bind_hosts from the AdGuard Home configuration
file, then listening sockets on the DNS port, then local interface
addresses. Card titles, metrics keys, history series and nftables
counters are generated from the discovered addresses (1, 2 or more).
Nothing in this file is specific to one household or one server.

Native implementation suggestion: expose the same aggregate data from an
authenticated AdGuard Home API endpoint and render native frontend cards,
instead of injecting JavaScript through a proxy.
"""
import gzip
import hashlib
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def _env(name, default=""):
    return os.environ.get(name, default).strip()


def _port(name, default):
    value = int(_env(name, str(default)))
    if not 1 <= value <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535")
    return value


# Automatic discovery of this server's DNS listen addresses.
# Override only when needed: AGH_DNS_IPS=<ip>[,<ip>...] or
# ADGUARD_CONFIG=<path to AdGuardHome.yaml>. See dns_discovery.py.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dns_discovery import discover_dns_addresses  # noqa: E402

DNS_DISCOVERY = discover_dns_addresses()
DNS_IPS = DNS_DISCOVERY.addresses
DNS_PORT = DNS_DISCOVERY.port
DNS_KEYS = DNS_DISCOVERY.keys
DNS_TITLES = DNS_DISCOVERY.titles

# The proxy normally listens on the first IPv4 DNS address, on a
# separate web port. Both values remain independently configurable.
_default_listen = next(
    (ip for ip in DNS_IPS if ":" not in ip), "127.0.0.1")
LISTEN = (_env("AGH_PROXY_LISTEN_IP", _default_listen),
          _port("AGH_PROXY_LISTEN_PORT", 8088))
UPSTREAM = (_env("AGH_UPSTREAM_IP", "127.0.0.1"),
            _port("AGH_UPSTREAM_PORT", 18088))
CONTAINER = _env("AGH_CONTAINER", "adguard-home")
NFT_TABLE_NAME = _env("AGH_NFT_TABLE", "adguard_dashboard_metrics")
if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", NFT_TABLE_NAME):
    raise ValueError("AGH_NFT_TABLE must be a simple nftables identifier")

HOP = {"connection", "keep-alive", "proxy-authenticate",
       "proxy-authorization", "te", "trailers", "transfer-encoding",
       "upgrade", "host", "content-length"}
SEM_INJECAO = {"/login.html", "/install.html"}
AMOSTRA_S = 1          # background sampler interval, seconds
HIST_MAX = 360          # chart points (360 x 1 s = 6 min)
TEMP_S = 1             # temperature refresh, seconds
TEMP_HIST_MAX = 360    # 360 x 1 s = 6 min of temperature


def build_nft_table(dns_ips=DNS_IPS, table_name=NFT_TABLE_NAME,
                    dns_port=DNS_PORT):
    """Generate counter-only nftables rules for the discovered addresses.

    One incoming/outgoing counter pair per address (dns1, dns2, ...).
    The inet family covers IPv4 and IPv6 in a single table. No
    verdict/drop rules are created. Incoming traffic is counted in
    prerouting (LAN clients) and output (local clients); outgoing
    traffic is counted in postrouting (LAN clients) and input (local
    clients, after reverse NAT when Docker is involved).
    """
    keys = tuple(f"dns{i}" for i in range(1, len(dns_ips) + 1))
    counters = []
    chains = {
        "incoming_external": ("prerouting", -150, "daddr", "dport", "in"),
        "incoming_local": ("output", -150, "daddr", "dport", "in"),
        "outgoing_external": ("postrouting", 150, "saddr", "sport", "out"),
        "outgoing_local": ("input", 150, "saddr", "sport", "out"),
    }
    for key in keys:
        counters.append(f"\tcounter {key}_in {{ }}")
        counters.append(f"\tcounter {key}_out {{ }}")
    body = [f"table inet {table_name} {{", *counters]
    for chain, (hook, priority, addr, port, direction) in chains.items():
        body.append(f"\tchain {chain} {{")
        body.append(
            f"\t\ttype filter hook {hook} priority {priority}; "
            "policy accept;")
        for key, ip in zip(keys, dns_ips):
            family = "ip6" if ":" in ip else "ip"
            body.append(
                f"\t\t{family} {addr} {ip} meta l4proto {{ tcp, udp }} "
                f"th {port} {dns_port} counter name {key}_{direction}")
        body.append("\t}")
    body.append("}")
    return "\n".join(body) + "\n"


NFT_TABELA = build_nft_table()

SCRIPT = r"""
<script id="agh-reference-cards-v1">
(function(){
  if(window.__aghReferenceCards) return;
  window.__aghReferenceCards = true;

  var TITULOS = [/consultas.*dns/i, /dns\s*queries/i, /bloquead/i,
                 /blocked/i, /malware/i, /sites adultos/i,
                 /adult websites/i, /anúncio/i, /anuncio/i];

  /* v17: className de elemento SVG não é texto no navegador
     real (SVGAnimatedString, sem indexOf) — ler sempre por
     aqui. Foi o erro que derrubou a v16 na tela do the user. */
  function classeDe(el){
    if(!el) return '';
    var c = el.className;
    if(typeof c === 'string') return c;
    if(c && typeof c.baseVal === 'string') return c.baseVal;
    try {
      if(el.getAttribute) return el.getAttribute('class') || '';
    } catch(e) {}
    return '';
  }
  function definirClasse(el, cls){
    if(!el) return;
    try { el.className = cls; } catch(e) {}
    if(classeDe(el) !== cls && el.setAttribute){
      try { el.setAttribute('class', cls); } catch(e) {}
    }
  }
  function seguro(fn){ try { return fn(); } catch(e) { return null; } }
  function temClasse(el, token){
    return classeDe(el).split(/\s+/).indexOf(token) >= 0;
  }

  function ehTitulo(el){
    /* v22: item do menu ("Serviços bloqueados") casa com o
       padrão de título e, com o menu antes do conteúdo no
       DOM, desviava a busca da grade. Título de card nunca
       está dentro do menu/nav. */
    if(ancestral(el, function(e){
      return e.tagName === 'NAV' || e.id === 'menu';
    })) return false;
    if(el.closest && (el.closest('.reference-card') ||
       el.closest('.native-reference-cabecalho') ||
       el.closest('#tela-alteracao-card'))) return false;
    /* v16 (causa raiz da altura não aplicar nos de cima):
       depois que o nosso cabeçalho entra no card, o texto do
       CARD inteiro passa a casar com o título e ele era
       escolhido como "elemento do título"; aí o valor (dentro
       do card) era excluído, estilizarNativos retornava cedo
       e nativosCards ficava vazio para sempre — aplicarTamanhos
       nunca alcançava a fileira de cima. Card/container com
       cabeçalho nosso ou gráfico dentro não é título. */
    if(descendentes(el).some(function(d){
      return classeDe(d)
               .indexOf('native-reference-cabecalho') >= 0 ||
             d.tagName === 'CANVAS' || d.tagName === 'SVG';
    })) return false;
    if(el.children && el.children.length > 2) return false;
    var t = (el.textContent || '').trim();
    if(!t || t.length > 60) return false;
    for(var i = 0; i < TITULOS.length; i++){
      if(TITULOS[i].test(t)) return true;
    }
    return false;
  }

  /* Estilo com !important: na tela real o inline comum perdia
     para o CSS do painel (título de fora continuava visível e o
     card continuava alto, com o valor colado no rodapé). */
  function imp(el, prop, valor){
    if(!el || !el.style) return;
    /* v16: NUNCA atribuir a propriedade comum depois do
       setProperty com !important — a atribuição comum tira a
       prioridade e o estilo passava a perder para a folha de
       estilo do painel/a nossa (altura salva de a small height perdia
       para height:auto !important e não aplicava). */
    if(el.style.setProperty){
      try { el.style.setProperty(prop, valor, 'important'); }
      catch(e) {}
      return;
    }
    var camel = prop.replace(/-([a-z])/g, function(m, c){
      return c.toUpperCase();
    });
    try { el.style[camel] = valor; } catch(e) {}
  }
  function desimp(el, prop){
    if(!el || !el.style) return;
    try {
      if(el.style.removeProperty) el.style.removeProperty(prop);
    } catch(e) {}
    var camel = prop.replace(/-([a-z])/g, function(m, c){
      return c.toUpperCase();
    });
    try { el.style[camel] = ''; } catch(e) {}
  }
  function garantirEstilo(){
    if(document.getElementById('native-reference-estilo')) return;
    var st = document.createElement('style');
    st.id = 'native-reference-estilo';
    st.textContent =
      '.native-reference-oculto{display:none !important;' +
      'visibility:hidden !important;height:0 !important;' +
      'min-height:0 !important;margin:0 !important;' +
      'padding:0 !important}' +
      /* v16: sem height na folha — height:auto !important
         aqui vencia a altura salva do card, e height:28px
         no gráfico impedia ele acompanhar a altura salva.
         Quem manda é o inline !important (imp). */
      '.native-reference-card{justify-content:flex-start !important}' +
      '.native-reference-grafico{display:block !important;' +
      'width:100% !important;max-width:100% !important;' +
      'min-width:0 !important}';
    (document.head || document.body).appendChild(st);
  }
  function ocultar(el){
    if(!el) return;
    if(classeDe(el).indexOf('native-reference-oculto') < 0){
      definirClasse(el, (classeDe(el) +
                      ' native-reference-oculto').trim());
    }
    imp(el, 'display', 'none');
    imp(el, 'visibility', 'hidden');
  }

  function descendentes(el, out){
    out = out || [];
    var filhos = el.children || [];
    for(var i = 0; i < filhos.length; i++){
      out.push(filhos[i]);
      descendentes(filhos[i], out);
    }
    return out;
  }

  /* Acha a grade dos cartões nativos: sobe a partir de um título
     conhecido até o pai cujos filhos são as colunas dos cartões
     (pelo menos 3 colunas com título nativo). */
  function acharGrade(){
    var todos = document.querySelectorAll('div,span,h1,h2,h3,h4,h5,p,small');
    var titulos = [];
    for(var i = 0; i < todos.length; i++){
      if(ehTitulo(todos[i])) titulos.push(todos[i]);
    }
    titulos = titulos.filter(function(el){
      return !titulos.some(function(o){ return o !== el && el.contains(o); });
    });
    if(titulos.length < 2) return null;
    var el = titulos[0];
    for(var nivel = 0; nivel < 8 && el.parentElement; nivel++){
      var pai = el.parentElement;
      var filhos = Array.prototype.slice.call(pai.children);
      var comTitulo = filhos.filter(function(f){
        return titulos.some(function(t){ return f.contains(t); });
      });
      if(filhos.length >= 3 && comTitulo.length >= 3){
        return {grade: pai, modelo: comTitulo[0], nativos: comTitulo,
                titulo: titulos.filter(function(t){
                  return comTitulo[0].contains(t);
                })[0] || titulos[0]};
      }
      el = pai;
    }
    return null;
  }

  /* v19: contenção da grade dos cards. Item de grade/flex com
     min-width:auto NÃO encolhe abaixo do conteúdo — com card de
     258px salvos e título sem quebra, a última coluna estourava
     a área visível (corte à direita + rolagem horizontal).
     min-width:0 em grade/coluna/card deixa tudo encolher junto
     com a janela; max-width:100% impede passar do pai. Só a
     grade dos cards e as colunas dela — header, container da
     página e estatísticas ficam intocados, e o número de
     colunas responsivo original não é forçado. */
  var gradeAtual = null;
  function conterGrade(grade){
    if(!grade) return;
    gradeAtual = grade;
    imp(grade, 'min-width', '0');
    imp(grade, 'max-width', '100%');
    grade.style.boxSizing = 'border-box';
    Array.prototype.slice.call(grade.children || [])
      .forEach(function(col){
        imp(col, 'min-width', '0');
        imp(col, 'max-width', '100%');
        col.style.boxSizing = 'border-box';
      });
  }

  function cloneRaso(el){
    var c;
    if(el.cloneNode){
      c = el.cloneNode(false);
    } else {
      c = document.createElement(el.tagName || 'div');
      definirClasse(c, classeDe(el));
    }
    if(c.removeAttribute) c.removeAttribute('id');
    c.id = '';
    return c;
  }

  /* Elemento do valor grande do cartão nativo (o número), para
     clonar a classe/fonte dele. */
  function acharValor(modelo, tituloEl){
    var melhor = null, maiorFonte = -1;
    descendentes(modelo).forEach(function(el){
      if(el === tituloEl || (tituloEl && tituloEl.contains(el))) return;
      if(el.children && el.children.length > 0) return;
      var t = (el.textContent || '').trim();
      if(!/^[\d][\d.,\s%]*$/.test(t)) return;
      var fonte = 0;
      try {
        fonte = parseFloat(window.getComputedStyle(el).fontSize) || 0;
      } catch(e) {}
      if(fonte >= maiorFonte){ maiorFonte = fonte; melhor = el; }
    });
    return melhor;
  }

  function ancestralComum(a, b, limite){
    var caminho = [];
    var el = a;
    while(el && el !== limite){ caminho.push(el); el = el.parentElement; }
    el = b;
    while(el && el !== limite){
      if(caminho.indexOf(el) >= 0) return el;
      el = el.parentElement;
    }
    return limite;
  }

  var VERDE = '#2fb344', AZUL = '#206bc4', LARANJA = '#f08c00';
  function legenda(itens){
    return itens.map(function(it){
      return '<span style="color:' + it[1] + '">■</span> ' + it[0];
    }).join(' &nbsp;');
  }

  /* Monta um medidor clonando a estrutura real do cartão nativo:
     mesma coluna, mesmo quadradinho (borda/fundo/cantos/padding),
     mesmo título e mesmo valor — tudo igual aos de cima. Layout
     limpo e enfileirado, igual nos 4 cartões:
       linha 1: título (sem quebrar)
       linha 2: legenda ■ cor nome (sem quebrar)
       gráfico
       linha A e linha B de valores, alinhadas entre os cartões
     linhas: [{id, texto, tipo}] com tipo 'valor' (número grande),
     'sub' (detalhe pequeno) ou 'banda' (taxa à esquerda e total
     pequeno à direita, na mesma linha). */
  function cartao(achado, titulo, legendaHtml, idGrafico, linhas,
                  alturaGrafico){
    var modelo = achado.modelo;
    var col = document.createElement('div');
    col.className = ((classeDe(modelo) || 'col-sm-6 col-lg-3')
      .replace(/\breference-card\b/g, '').trim() || 'col-sm-6 col-lg-3')
      + ' reference-card';
    imp(col, 'min-width', '0');
    imp(col, 'max-width', '100%');
    col.style.boxSizing = 'border-box';

    var cartaoNativo = (modelo.children && modelo.children[0]) || modelo;
    var tituloEl = achado.titulo;
    var valorEl = acharValor(modelo, tituloEl);
    var corpo = (tituloEl && valorEl)
      ? ancestralComum(tituloEl, valorEl, cartaoNativo) : cartaoNativo;

    /* Clona a cadeia cartaoNativo -> ... -> corpo, aninhada. */
    var cadeia = [];
    var el = corpo;
    while(el && el !== modelo){ cadeia.unshift(el); el = el.parentElement; }
    if(!cadeia.length) cadeia = [cartaoNativo];
    var topo = null, atual = null, clones = [];
    cadeia.forEach(function(orig){
      var c = cloneRaso(orig);
      clones.push(c);
      c.className = classeDe(c)
        .replace(/\bnative-reference-card\b/g, '').trim();
      if(!topo) topo = c;
      if(atual) atual.appendChild(c);
      atual = c;
    });
    var destino = atual;
    /* Altura mínima (v10): nada de min-height herdado do nativo
       (esticava o card); padding enxuto, borda logo abaixo da
       última linha. */
    clones.forEach(function(c, i){
      imp(c, 'padding', i === 0 ? '4px 12px' : '0');
      imp(c, 'margin', '0');
      imp(c, 'min-height', '0');
      imp(c, 'height', 'auto');
    });
    topo.style.boxSizing = 'border-box';
    /* v18: conteúdo nunca vaza para fora do card. */
    imp(topo, 'overflow', 'hidden');
    imp(topo, 'max-width', '100%');
    imp(topo, 'min-width', '0');
    col.appendChild(topo);

    /* Título como elemento PRÓPRIO visível (v6): na v5 ele era um
       clone do elemento de título do cartão nativo e não aparecia
       na tela real (classe/estilo do nativo escondia o clone fora
       do contexto dele). Nada de depender de elemento clonado
       para o texto que identifica o cartão. */
    var t = document.createElement('div');
    t.className = 'reference-card-titulo';
    t.textContent = titulo;
    t.style.display = 'block';
    t.style.visibility = 'visible';
    t.style.opacity = '1';
    t.style.color = 'inherit';
    t.style.position = 'static';
    t.style.height = 'auto';
    t.style.fontWeight = '600';
    t.style.textTransform = 'none';
    t.style.fontSize = '.85rem';
    t.style.whiteSpace = 'nowrap';
    t.style.lineHeight = '1.05';
    t.style.margin = '0';
    destino.appendChild(t);

    var leg = document.createElement('div');
    leg.className = 'reference-card-legenda';
    leg.style.display = 'block';
    leg.style.visibility = 'visible';
    leg.style.opacity = '1';
    leg.style.color = 'inherit';
    leg.style.fontSize = '.76em';
    leg.style.whiteSpace = 'nowrap';
    leg.style.lineHeight = '1.05';
    leg.style.marginTop = '0';
    leg.innerHTML = legendaHtml;
    destino.appendChild(leg);

    var canvas = document.createElement('canvas');
    canvas.id = idGrafico;
    canvas.width = 560;
    canvas.height = 56;
    canvas.style.width = '100%';
    canvas.style.maxWidth = '100%';
    canvas.style.minWidth = '0';
    /* v35: altura do gráfico TRAVADA (!important, flex
       none): antes o aplicarTamanhos punha 37px
       !important (117-80) e a temperatura de 1 s punha
       18px comum por cima — as duas brigavam e o gráfico
       encolhia/esticava pra cima e pra baixo pulando. */
    var altGraf = (alturaGrafico || 28) + 'px';
    imp(canvas, 'height', altGraf);
    imp(canvas, 'min-height', altGraf);
    imp(canvas, 'max-height', altGraf);
    imp(canvas, 'flex', '0 0 auto');
    imp(canvas, 'flex-shrink', '0');
    imp(canvas, 'flex-grow', '0');
    canvas.style.display = 'block';
    canvas.style.margin = '1px 0';
    destino.appendChild(canvas);

    linhas.forEach(function(linha){
      var l;
      if(linha.tipo === 'valor'){
        /* Valor também como elemento próprio visível (v6), pelo
           mesmo motivo do título: clone do nativo pode sumir. */
        l = document.createElement('div');
        l.style.display = 'block';
        l.style.visibility = 'visible';
        l.style.opacity = '1';
        l.style.color = 'inherit';
        l.style.fontWeight = '600';
        l.style.fontSize = '.95rem';
        l.id = linha.id;
        l.textContent = linha.texto;
      } else if(linha.tipo === 'banda'){
        l = document.createElement('div');
        l.style.fontSize = '.82rem';
        l.style.display = 'flex';
        l.style.justifyContent = 'space-between';
        l.style.alignItems = 'baseline';
        l.style.gap = '.25rem';
        l.style.minWidth = '0';
        l.style.maxWidth = '100%';
        var taxa = document.createElement('span');
        taxa.style.visibility = 'visible';
        taxa.style.opacity = '1';
        taxa.style.color = 'inherit';
        taxa.style.fontWeight = '600';
        taxa.style.fontSize = '1em';
        taxa.id = linha.id;
        taxa.textContent = linha.texto;
        var total = document.createElement('span');
        total.id = linha.id + '-total';
        total.style.fontSize = '.78em';
        total.style.whiteSpace = 'nowrap';
        total.style.opacity = '1';
        total.style.color = 'inherit';
        total.textContent = linha.total;
        l.appendChild(taxa);
        l.appendChild(total);
      } else {
        /* Smaller sub-text (.72em) so the RAM detail line
           fits whole in a 249/258px card and on mobile,
           without clipping the final character. */
        l = document.createElement('div');
        /* Only the cores/min/max line is longer than the RAM
           detail and clipped its final "C" on a real screen;
           smaller font on that line, other sub-text .72em. */
        var isTempDetail =
          linha.id === 'med-cpu-temp-detalhe';
        l.style.fontSize = isTempDetail ? '.62em' : '.72em';
        l.style.letterSpacing = isTempDetail ?
          '-.02em' : '-.01em';
        if(isTempDetail) l.style.paddingRight = '2px';
        l.style.opacity = linha.branco ? '1' : '.75';
        if(linha.branco) l.style.color = 'inherit';
        l.style.maxWidth = '100%';
        l.style.minWidth = '0';
        l.id = linha.id;
        l.textContent = linha.texto;
        if(linha.oculto) l.style.display = 'none';
      }
      l.style.whiteSpace = 'nowrap';
      l.style.lineHeight = '1.1';
      /* Tighter sub-text so the extra CPU temperature detail
         line fits the saved card height without clipping. */
      l.style.minHeight = (linha.tipo === 'sub') ?
        '.82rem' : '1rem';
      destino.appendChild(l);
    });
    return col;
  }

  /* ---- Cards NATIVOS (fileira de cima) no mesmo visual dos
     medidores (v7, pedido do the user: "os quatro de baixo ficou
     bonitinho, deixa os quatro de cima bonitinho também").
     Só visual: nenhum nó do painel é movido ou apagado — título
     de fora só é escondido, valor/percentual/gráfico são os
     mesmos elementos, reordenados com flex (order) e com um
     cabeçalho próprio nosso (título + legenda) inserido no topo
     do card. Se o React redesenhar, o vigia reaplica sem
     duplicar. */
  var nativosCards = [];
  var nativosGraficos = [];   /* {id, serie, cor, nativo, canvas} */
  var ultimoStats = 0;
  var graficoPendente = false;

  /* Mesmas leituras dos cards de cima, no /control/stats do
     próprio painel (sessão do navegador). Só o estilo do gráfico
     muda para o preenchido dos de baixo; dado nenhum muda. */
  function serieDoCard(titulo){
    if(/consultas|dns\s*queries/i.test(titulo)) return 'dns_queries';
    if(/anúncio|anuncio|blocked by|bloqueados/i.test(titulo) &&
       !/ameaça|malware|adulto/i.test(titulo)) return 'blocked_filtering';
    if(/ameaça|malware|safebrowsing/i.test(titulo)){
      return 'replaced_safebrowsing';
    }
    if(/adulto|parental/i.test(titulo)) return 'replaced_parental';
    return null;
  }

  function ramoDaColuna(col, el){
    var e = el;
    while(e && e.parentElement && e.parentElement !== col){
      e = e.parentElement;
    }
    return (e && e.parentElement === col) ? e : null;
  }

  function ramoDoContainer(container, el){
    var e = el;
    while(e && e.parentElement && e.parentElement !== container){
      e = e.parentElement;
    }
    return (e && e.parentElement === container) ? e : null;
  }

  /* Desce enquanto um único filho contém gráfico e valor juntos;
     para onde os dois se separam em ramos irmãos. */
  function containerInterno(ramo, els){
    var c = ramo;
    for(var i = 0; i < 8 && c; i++){
      var filhos = Array.prototype.slice.call(c.children || []);
      var cand = filhos.filter(function(f){
        return els.every(function(e){ return f.contains(e); });
      });
      if(cand.length === 1 && filhos.length >= 1 &&
         cand[0] !== els[0] && cand[0] !== els[1]){
        c = cand[0];
      } else break;
    }
    return c;
  }

  function corDoCard(tituloEl, titulo){
    try {
      var cor = window.getComputedStyle(tituloEl).color;
      if(cor && /^(rgb|#)/.test(cor)) return cor;
    } catch(e) {}
    if(/anúncio|anuncio|blocked/i.test(titulo)) return '#e03131';
    if(/ameaça|malware|phishing/i.test(titulo)) return '#f08c00';
    if(/adult/i.test(titulo)) return '#7048e8';
    return '#868e96';
  }

  function estilizarNativos(achado){
    if(!achado || !achado.nativos) return;
    garantirEstilo();
    nativosCards = [];
    nativosGraficos = [];
    achado.nativos.forEach(function(col){
      if(classeDe(col).indexOf('reference-card') >= 0) return;
      var tituloEl = null;
      descendentes(col).forEach(function(el){
        if(tituloEl) return;
        if(el.closest && el.closest('.native-reference-cabecalho')) return;
        if(ehTitulo(el) &&
           !descendentes(el).some(function(d){ return ehTitulo(d); })){
          tituloEl = el;
        }
      });
      if(!tituloEl) return;
      var titulo = (tituloEl.textContent || '').trim();
      var grafico = null, percentual = null;
      descendentes(col).forEach(function(el){
        if(!grafico && (el.tagName === 'CANVAS' ||
                        el.tagName === 'SVG')) grafico = el;
        if(!percentual && (!el.children || !el.children.length) &&
           /^\d+([.,]\d+)?%$/.test((el.textContent || '').trim())){
          percentual = el;
        }
      });
      var valor = acharValor(col, tituloEl);
      if(!grafico || !valor) return;
      var ramo = ramoDaColuna(col, grafico) || ramoDaColuna(col, valor);
      if(!ramo) return;
      var container = containerInterno(ramo, [grafico, valor]);
      if(!container) return;

      /* Cabeçalho próprio: título em negrito + legenda ■, igual
         aos medidores de baixo. */
      var cab = null;
      descendentes(container).forEach(function(el){
        if(!cab && classeDe(el)
             .indexOf('native-reference-cabecalho') >= 0) cab = el;
      });
      /* Sem atalho de "já estilizado": reaplica os estilos
         compactos sempre (idempotente, sem duplicar cabeçalho),
         para ajuste de altura valer também sem F5. */
      if(!cab){
        cab = document.createElement('div');
        cab.className = 'native-reference-cabecalho';
        var t = document.createElement('div');
        t.className = 'native-reference-titulo';
        t.textContent = titulo;
        t.style.display = 'block';
        t.style.visibility = 'visible';
        t.style.opacity = '1';
        t.style.color = 'inherit';
        t.style.fontWeight = '600';
        t.style.fontSize = '.9rem';
        t.style.whiteSpace = 'nowrap';
        t.style.lineHeight = '1.1';
        t.style.margin = '0';
        cab.appendChild(t);
        var leg = document.createElement('div');
        leg.className = 'native-reference-legenda';
        leg.style.display = 'block';
        leg.style.visibility = 'visible';
        leg.style.opacity = '1';
        leg.style.color = 'inherit';
        leg.style.fontSize = '.8em';
        leg.style.whiteSpace = 'nowrap';
        leg.style.lineHeight = '1.1';
        leg.style.marginTop = '0';
        leg.innerHTML = legenda([['histórico',
                                  corDoCard(tituloEl, titulo)]]);
        cab.appendChild(leg);
        if(container.children && container.children.length &&
           container.insertBefore){
          container.insertBefore(cab, container.children[0]);
        } else {
          container.appendChild(cab);
        }
      }
      cab.style.order = '0';
      imp(cab, 'flex-grow', '0');
      imp(cab, 'flex-shrink', '0');
      imp(cab, 'margin', '0');

      /* Título de fora some de verdade (v9): TODOS os elementos
         da coluna com o texto exato do título, fora do nosso
         cabeçalho, mais o ramo deles quando o ramo só tem o
         título (o título colorido abaixo do card). Classe +
         display:none !important, porque o inline comum da v8
         não pegou na tela real. O dado continua no DOM. */
      descendentes(col).forEach(function(el){
        if(cab.contains(el)) return;
        if((el.textContent || '').trim() !== titulo) return;
        if(el.children && el.children.length > 2) return;
        if(el.contains(grafico) || el.contains(valor)) return;
        ocultar(el);
        var ramoTitulo = ramoDaColuna(col, el);
        if(ramoTitulo && ramoTitulo !== ramo &&
           !ramoTitulo.contains(grafico) &&
           !ramoTitulo.contains(valor) &&
           !ramoTitulo.contains(cab)){
          ocultar(ramoTitulo);
        }
        var pai = el.parentElement;
        while(pai && pai !== col && pai !== ramo &&
              !pai.contains(grafico) && !pai.contains(valor) &&
              !pai.contains(cab) &&
              (pai.textContent || '').trim() === titulo){
          ocultar(pai);
          pai = pai.parentElement;
        }
      });

      /* Altura compacta de antes do restyle, igual à dos
         medidores de baixo, sem vão: overrides !important em
         toda a cadeia do card (height/justify/margin/flex-grow
         do CSS do painel esticavam o card e colavam o valor no
         rodapé). Reordena com flex, sem mover nó do painel:
         cabeçalho -> gráfico -> valor logo abaixo. */
      var cadeia = [];
      var elo = container;
      while(elo && elo !== col){ cadeia.push(elo); elo = elo.parentElement; }
      cadeia.forEach(function(el){
        imp(el, 'padding', el === ramo ? '5px 12px' : '0');
        imp(el, 'height', 'auto');
        imp(el, 'min-height', '0');
        imp(el, 'max-height', 'none');
        imp(el, 'justify-content', 'flex-start');
        imp(el, 'flex-grow', '0');
      });
      imp(container, 'display', 'flex');
      imp(container, 'flex-direction', 'column');
      container.style.boxSizing = 'border-box';
      var ramoGrafico = ramoDoContainer(container, grafico);
      var ramoValor = ramoDoContainer(container, valor);
      var ramoPct = percentual
        ? ramoDoContainer(container, percentual) : null;
      Array.prototype.slice.call(container.children || [])
        .forEach(function(filho){
          if(filho === cab) filho.style.order = '0';
          else if(filho === ramoGrafico) filho.style.order = '2';
          else if(filho === ramoValor) filho.style.order = '3';
          else if(filho === ramoPct) filho.style.order = '4';
          else filho.style.order = '1';
          imp(filho, 'flex-grow', '0');
          imp(filho, 'flex-shrink', '0');
          imp(filho, 'margin-top', '0');
          imp(filho, 'margin-bottom', '0');
          imp(filho, 'padding', '0');
          if(filho !== ramoGrafico){
            imp(filho, 'height', 'auto');
            imp(filho, 'min-height', '0');
          }
        });
      if(ramoGrafico){
        imp(ramoGrafico, 'position', 'static');
        imp(ramoGrafico, 'height', 'auto');
        /* v18: gráfico encolhe em altura baixa em vez de
           empurrar o valor para fora do card. */
        imp(ramoGrafico, 'min-height', '0');
        imp(ramoGrafico, 'flex-shrink', '1');
        imp(ramoGrafico, 'overflow', 'hidden');
        imp(ramoGrafico, 'margin', '2px 0');
      }
      /* Gráfico no mesmo estilo preenchido dos de baixo (v9):
         canvas nosso, desenhado pela mesma função dos medidores
         a partir das mesmas leituras do /control/stats. O
         gráfico nativo só some depois que o nosso desenha; se
         o stats falhar, ele continua visível em 28px. */
      var serie = serieDoCard(titulo);
      if(serie && ramoGrafico){
        var idGraf = 'nativo-grafico-' + serie;
        var nosso = null;
        descendentes(ramoGrafico).forEach(function(el){
          if(!nosso && el.id === idGraf) nosso = el;
        });
        if(!nosso){
          nosso = document.createElement('canvas');
          nosso.id = idGraf;
          nosso.className = 'native-reference-grafico';
          nosso.width = 560;
          nosso.height = 56;
          ramoGrafico.appendChild(nosso);
        }
        imp(nosso, 'display', 'block');
        imp(nosso, 'width', '100%');
        imp(nosso, 'height', '28px');
        imp(nosso, 'margin', '0');
        nativosGraficos.push({id: idGraf, serie: serie,
                              cor: corDoCard(tituloEl, titulo),
                              nativo: grafico, canvas: nosso});
        if(grafico.style.display !== 'none') graficoPendente = true;
      }
      imp(grafico, 'width', '100%');
      imp(grafico, 'height', '28px');
      if(ramoValor){
        imp(ramoValor, 'margin-top', '0');
        imp(ramoValor, 'min-height', '1.05rem');
        imp(ramoValor, 'justify-content', 'flex-start');
      }
      imp(valor, 'margin-top', '0');
      imp(valor, 'height', 'auto');
      valor.style.fontWeight = '600';
      valor.style.fontSize = '1rem';
      valor.style.lineHeight = '1.1';
      if(percentual){
        imp(percentual, 'margin-top', '0');
        percentual.style.fontWeight = '600';
        percentual.style.fontSize = '.8rem';
        percentual.style.opacity = '.75';
      }
      if(classeDe(ramo).indexOf('native-reference-card') < 0){
        definirClasse(ramo, (classeDe(ramo) +
                          ' native-reference-card').trim());
      }
      /* v18: guarda a coluna REAL no card. Nunca procurar a
         coluna subindo ancestrais atrás de classe "col" (não
         existe nas classes hashed do painel): era isso que
         aplicava a largura num ancestral da página inteira
         e bagunçava header/grade/estatísticas. */
      ramo._referenceColumn = col;
      imp(col, 'min-width', '0');
      imp(col, 'max-width', '100%');
      col.style.boxSizing = 'border-box';
      imp(ramo, 'overflow', 'hidden');
      imp(ramo, 'max-width', '100%');
      imp(ramo, 'min-width', '0');
      ramo.style.boxSizing = 'border-box';
      imp(container, 'overflow', 'hidden');
      imp(container, 'max-width', '100%');
      imp(container, 'min-width', '0');
      nativosCards.push(ramo);
    });
    if(graficoPendente){
      graficoPendente = false;
      atualizarNativos(true);
    }
  }

  /* Os 8 cards com a MESMA altura: a referência é a altura
     compacta dos medidores de baixo (a de antes do restyle dos
     de cima, pedido do the user) — nunca esticar os de baixo até a
     altura exagerada que os de cima tinham. */
  function equalizar(){
    var cols = Array.prototype.slice.call(
      document.querySelectorAll('.reference-card')).filter(function(c){
        return classeDe(c).indexOf('reference-card') >= 0;
      });
    /* v16: card com altura SALVA pelo the user fica fora da
       equalização — antes ela media/reaplicava 108px em todos
       (e no resize rodava sozinha, sem reaplicar os tamanhos),
       apagando a altura que ele escolheu. */
    function idDoCard(col, classeTitulo){
      var titulo = '';
      descendentes(col).forEach(function(el){
        if(!titulo && classeDe(el)
             .indexOf(classeTitulo) >= 0){
          titulo = (el.textContent || '').trim();
        }
      });
      return (typeof idDoTitulo === 'function')
        ? idDoTitulo(titulo) : null;
    }
    function temAlturaSalva(id){
      return !!(id && typeof tamanhos !== 'undefined' &&
                tamanhos[id] && tamanhos[id].altura);
    }
    var paresMed = cols.map(function(c){
      return {topo: c.children[0],
              id: idDoCard(c, 'reference-card-titulo')};
    }).filter(function(p){ return !!p.topo; });
    var paresNat = nativosCards.map(function(ramo){
      return {topo: ramo,
              id: idDoCard(ramo, 'native-reference-titulo')};
    });
    var pares = paresMed.concat(paresNat);
    if(!pares.length) return;
    var livres = pares.filter(function(p){
      return !temAlturaSalva(p.id);
    });
    livres.forEach(function(p){ desimp(p.topo, 'min-height'); });
    var alvo = 0;
    paresMed.forEach(function(p){
      if(!temAlturaSalva(p.id) && p.topo.offsetHeight > alvo){
        alvo = p.topo.offsetHeight;
      }
    });
    if(!alvo) livres.forEach(function(p){
      if(p.topo.offsetHeight > alvo) alvo = p.topo.offsetHeight;
    });
    /* Teto da altura mínima (v10): 108px nos cards sem
       altura salva. */
    if(alvo > 108) alvo = 108;
    if(alvo) livres.forEach(function(p){
      imp(p.topo, 'min-height', alvo + 'px');
      p.topo.style.boxSizing = 'border-box';
    });
  }

  /* Desenha os gráficos de cima no mesmo estilo preenchido dos
     de baixo, com as mesmas leituras do /control/stats. */
  function atualizarNativos(forcar){
    if(!nativosGraficos.length) return;
    var agora = Date.now();
    if(!forcar && agora - ultimoStats < 8000) return;
    ultimoStats = agora;
    fetch('/control/stats', {credentials: 'same-origin'})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(s){
        if(!s) return;
        nativosGraficos.forEach(function(g){
          var dados = s[g.serie];
          if(!dados || dados.length < 2) return;
          desenhar(g.id, [{dados: dados, cor: g.cor}], 0);
          ocultar(g.nativo);
        });
      }).catch(function(){});
  }

  function ehDashboardTemp(){
    try {
      var caminho = (window.location &&
                     window.location.pathname) || '';
      if(/login|install/i.test(caminho)) return false;
      var hash = ((window.location &&
                   window.location.hash) || '')
        .split('?')[0].replace(/\/+$/, '');
      return hash === '' || hash === '#' ||
             hash === '#/dashboard';
    } catch(e) { return false; }
  }
  /* Temperature strip in General statistics removed:
     clear any residue from an older version, any route. */
  function removerFaixaTemperatura(){
    Array.prototype.slice.call(
      document.querySelectorAll('.temperature-reference'))
      .filter(function(el){ return temClasse(el, 'temperature-reference'); })
      .forEach(function(el){ if(el.remove) el.remove(); });
  }
  var ultimasSeriesCpu = null;
  /* Cores/min/max under the CPU card sub-text,
     updated every 1 s. */
  function textoDetalheTemperatura(temp){
    var partes = [];
    if(temp.cores && temp.cores.length){
      partes.push('cores ' +
        Math.min.apply(null, temp.cores) + '–' +
        Math.max.apply(null, temp.cores) + ' °C');
    }
    if(temp.min_fmt && temp.max_fmt){
      partes.push('min ' + temp.min_fmt +
                  ' · max ' + temp.max_fmt);
    }
    return partes.join(' · ');
  }
  function aplicarTemperatura(temp){
    if(!temp) return;
    var legTemp = document.getElementById('med-cpu-temp-legenda');
    var detCpu = document.getElementById('med-cpu-temp-detalhe');
    var grafCpu = document.getElementById('med-grafico-cpu');
    if(temp.current !== null && temp.current !== undefined){
      var textoDet = textoDetalheTemperatura(temp);
      if(detCpu){
        detCpu.textContent = textoDet;
        detCpu.style.display = textoDet ? 'block' : 'none';
      }
      /* v35: altura do gráfico NUNCA muda aqui (era a
         briga 37px x 18px que fazia pular). */
      por('med-cpu-temp-valor', temp.current_fmt ||
        (Number(temp.current).toFixed(1) + ' °C'));
      if(legTemp) legTemp.style.display = 'inline';
      if(ultimasSeriesCpu){
        /* v33: área e escalas 100% FIXAS, igual aos outros
           gráficos — CPU (%) e temperatura (°C) na MESMA
           escala fixa 0-100, janela de tempo fixa de 6 min,
           sem degrau/histerese/suavização. Só as linhas
           mexem: ponto novo entra à direita e a forma antiga
           nunca estica/encolhe nem muda de altura. */
        var series = [];
        if(temp.hist && temp.hist.length >= 2){
          series.push({dados: temp.hist, cor: LARANJA,
                       passo: 1, faixa: [20, 70]});
        }
        series = series.concat(ultimasSeriesCpu.slice(0, 2));
        desenhar('med-grafico-cpu', series, 0, {fixo: 100});
      }
    } else {
      if(legTemp) legTemp.style.display = 'none';
      if(detCpu) detCpu.style.display = 'none';
      if(ultimasSeriesCpu){
        desenhar('med-grafico-cpu',
                 ultimasSeriesCpu.slice(0, 2), 0, {fixo: 100});
      }
    }
  }
  var tempBuscando = false;
  function atualizarTemperaturaRapida(){
    if(!ehDashboardTemp() || tempBuscando) return;
    if(!document.querySelector('.reference-card')) return;
    tempBuscando = true;
    fetch('/__reference-temperature',
          {credentials: 'same-origin'})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if(d && ehDashboardTemp()) aplicarTemperatura(d.temperature);
      }).catch(function(){})
      .then(function(){ tempBuscando = false; });
  }
  function montar(){
    seguro(function(){ removerFaixaTemperatura(); });
    /* v17: cada bloco isolado — erro numa parte (menu,
       tamanhos) NUNCA derruba medidores/restyle, e vice-versa. */
    seguro(function(){ montarCategoriaCard(); });
    seguro(function(){ buscarTamanhos(false); });
    /* v22: com a tela de edição aberta dentro do conteúdo,
       o vigia só garante ela lá (sem duplicar) e NÃO mexe
       na grade escondida atrás dela. Ao fechar, o próximo
       montar remonta medidores/restyle se precisar. */
    if(typeof telaCardAberta !== 'undefined' && telaCardAberta){
      seguro(function(){ garantirTelaCard(); });
      return true;
    }
    var achado = seguro(function(){ return acharGrade(); });
    if(!achado) return false;
    seguro(function(){ conterGrade(achado.grade); });
    if(document.querySelector('.reference-card')){
      seguro(function(){ estilizarNativos(achado); });
      seguro(function(){ equalizar(); });
      seguro(function(){ aplicarTamanhos(); });
      seguro(function(){ atualizarNativos(false); });
      return true;
    }
    var linhasCpu = [{id: 'med-cpu', texto: '—', tipo: 'valor'},
       {id: 'med-cpu-sub', texto: 'uso agora', tipo: 'sub', branco: true},
       {id: 'med-cpu-temp-detalhe', texto: '', tipo: 'sub',
        branco: true, oculto: true}];
    var linhasRam = [{id: 'med-ram', texto: '—', tipo: 'valor'},
       {id: 'med-ram-sub', texto: 'consumo do AdGuard', tipo: 'sub'}];
    function linhasBanda(suf){
      return [{id: 'med-banda-' + suf + '-entrada',
        texto: 'Entrada ↓ —', total: 'total —', tipo: 'banda'},
       {id: 'med-banda-' + suf + '-saida',
        texto: 'Saída ↑ —', total: 'total —', tipo: 'banda'}];
    }
    var cartoes = [['Processador',
      '<span style="font-size:.68em;letter-spacing:-.04em;line-height:1">' +
      legenda([['AdGuard', VERDE], ['servidor', AZUL]]) +
      '<span id="med-cpu-temp-legenda" style="display:none">' +
      ' <span style="color:' + LARANJA + '">■</span> ' +
      'temp. <span id="med-cpu-temp-valor" ' +
      'style="margin-left:.35rem;font-size:.95rem;line-height:1;font-weight:700;color:' + LARANJA + '"></span></span>' +
      '</span>',
      'med-grafico-cpu', linhasCpu, 38],
     ['Memória RAM', legenda([['AdGuard', VERDE]]),
      'med-grafico-ram', linhasRam]];
    DNS_CARDS.forEach(function(d){
      cartoes.push([d.nome,
        legenda([['entrada', VERDE], ['saída', AZUL]]),
        'med-grafico-' + d.id, linhasBanda(d.id)]);
    });
    cartoes.forEach(function(c){
      seguro(function(){
        achado.grade.appendChild(
          cartao(achado, c[0], c[1], c[2], c[3], c[4]));
      });
    });
    seguro(function(){ conterGrade(achado.grade); });
    seguro(function(){ estilizarNativos(achado); });
    seguro(function(){ equalizar(); });
    seguro(function(){ aplicarTamanhos(); });
    seguro(function(){ atualizar(); });
    seguro(function(){ atualizarNativos(true); });
    return true;
  }

  function por(id, v){
    var e = document.getElementById(id);
    if(e && v !== undefined && v !== null && v !== '') e.textContent = v;
  }

  /* Gráfico de linhas com área preenchida. Escala dinâmica:
     - banda/CPU: do zero até o pico (linha nunca morta no chão
       quando há tráfego/uso);
     - RAM: janela em torno dos valores (variação pequena fica
       visível), com amplitude mínima para não exagerar ruído. */
  /* v41: escalas ESTÁVEIS em degraus (1-2-5) com
     histerese: o teto/janela só muda quando o pico sai
     da faixa, nunca a cada segundo — ponto antigo não
     muda de altura nem a escala pula. */
  var escalasEstaveis = {};
  function degrauAcima(valor){
    var pot = Math.pow(10, Math.floor(Math.log10(
      Math.max(valor, 1e-9))));
    var mantissa = valor / pot;
    var degrau = mantissa <= 1 ? 1 : mantissa <= 2 ? 2 :
      mantissa <= 5 ? 5 : 10;
    return degrau * pot;
  }
  function tetoEstavel(id, pico){
    var alvo = degrauAcima(Math.max(pico, 1));
    var atual = escalasEstaveis[id];
    if(!atual || pico > atual || pico <= atual * 0.2){
      escalasEstaveis[id] = alvo;
      return alvo;
    }
    return atual;
  }
  function janelaEstavel(id, minDados, maxDados, janela){
    var atual = escalasEstaveis[id];
    if(atual && minDados >= atual[0] &&
       maxDados <= atual[1] &&
       (maxDados - minDados) > (atual[1] - atual[0]) * 0.2){
      return atual;
    }
    var amp = degrauAcima(Math.max(maxDados - minDados,
                                   janela) * 1.3);
    var meio = (maxDados + minDados) / 2;
    var passoCentro = amp / 4;
    meio = Math.round(meio / passoCentro) * passoCentro;
    var nova = [meio - amp / 2, meio + amp / 2];
    if(minDados < nova[0] || maxDados > nova[1]){
      amp = degrauAcima(amp * 1.01);
      nova = [meio - amp / 2, meio + amp / 2];
    }
    escalasEstaveis[id] = nova;
    return nova;
  }
  function desenhar(id, series, janela, opcoes){
    var c = document.getElementById(id);
    if(!c || !c.getContext) return;
    var ctx = c.getContext('2d');
    var W = c.width, H = c.height, pad = 6;
    ctx.clearRect(0, 0, W, H);
    var todos = [];
    series.forEach(function(s){
      if(!s.escalaMax) todos = todos.concat(s.dados || []);
    });
    if(todos.length < 2){
      todos = [];
      series.forEach(function(s){ todos = todos.concat(s.dados || []); });
    }
    var fixo = opcoes && opcoes.fixo;
    var janelaTempo = opcoes && opcoes.janelaTempo;
    if(todos.length < 2 && !fixo) return;
    var min, max;
    if(fixo){
      /* v33: teto/chão fixos (0..100) — nunca recalcula. */
      min = 0; max = fixo;
    } else if(janela){
      var faixaRam = janelaEstavel(
        id, Math.min.apply(null, todos),
        Math.max.apply(null, todos), janela);
      min = faixaRam[0]; max = faixaRam[1];
    } else {
      min = 0;
      var pico = Math.max.apply(null, todos.concat([1]));
      max = tetoEstavel(id, pico * 1.15);
    }
    function xy(dados, i, s){
      /* v35: faixas FIXAS separadas (CPU 0-20%, temp
         20-70 °C): linhas legíveis sem escala dinâmica;
         ponto antigo nunca muda de altura. */
      var lo = (s && s.faixa) ? s.faixa[0] : min;
      var hi = (s && s.faixa) ? s.faixa[1] : max;
      var v = Math.max(lo, Math.min(hi, dados[i]));
      var x;
      if(fixo || janelaTempo){
        /* v33: janela de tempo FIXA de 360 s ancorada à
           direita; espaçamento entre pontos nunca muda
           (antes era i/(len-1) e a faixa esticava/encolhia
           conforme o histórico crescia a cada segundo). */
        var idade = (dados.length - 1 - i) *
                    ((s && s.passo) || 1);
        x = W - pad - (W - 2 * pad) *
            Math.min(idade, 360) / 360;
      } else {
        x = pad + (W - 2 * pad) * i / (dados.length - 1);
      }
      return [x, H - pad - (H - 2 * pad) * (v - lo) / (hi - lo)];
    }
    series.forEach(function(s){
      var dados = s.dados || [];
      if((fixo || janelaTempo) && dados.length >= 1){
        /* Full-width from the first paint, like the other
           charts: while real history has not filled the
           360 s window yet, the left side repeats the
           FIRST real reading as a flat visual base (no
           invented variation); real points enter on the
           right and the base shrinks away. */
        var alvo = Math.floor(360 / ((s && s.passo) || 1)) + 1;
        if(dados.length < alvo){
          var base = [];
          for(var k = 0; k < alvo - dados.length; k++)
            base.push(dados[0]);
          dados = base.concat(dados);
        }
      }
      if(dados.length < 2) return;
      ctx.beginPath();
      var primeiro = null;
      for(var i = 0; i < dados.length; i++){
        var p = xy(dados, i, s);
        if(i === 0){ primeiro = p; ctx.moveTo(p[0], p[1]); }
        else ctx.lineTo(p[0], p[1]);
      }
      ctx.strokeStyle = s.cor;
      ctx.lineWidth = 3;
      ctx.lineJoin = 'round';
      ctx.stroke();
      ctx.lineTo(pad + (W - 2 * pad), H - pad);
      ctx.lineTo(primeiro[0], H - pad);
      ctx.closePath();
      ctx.globalAlpha = 0.15;
      ctx.fillStyle = s.cor;
      ctx.fill();
      ctx.globalAlpha = 1;
    });
  }

  var medBuscando = false;
  function atualizar(){
    if(medBuscando) return;
    if(!document.querySelector('.reference-card')) return;
    atualizarNativos(false);
    medBuscando = true;
    fetch('/__reference-metrics', {credentials: 'same-origin'})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(m){
        if(!m) return;
        por('med-cpu', m.cpu);
        por('med-cpu-sub', 'AdGuard agora · servidor ' + (m.cpu_srv || '—'));
        ultimasSeriesCpu = [
          {dados: m.hist_cpu, cor: VERDE, passo: 1,
           faixa: [0, 20]},
          {dados: m.hist_cpu_srv, cor: AZUL, passo: 1,
           faixa: [0, 20]}];
        aplicarTemperatura(m.temperature || {});
        por('med-ram', m.ram);
        por('med-ram-sub', 'AdGuard · servidor ' + (m.ram_srv || '—'));
        desenhar('med-grafico-ram', [
          {dados: m.hist_ram, cor: VERDE, passo: 1}], 16,
          {janelaTempo: 360});
        DNS_CARDS.forEach(function(cartao){
          var suf = cartao.id;
          var d = (m.dns || {})[suf] || {};
          por('med-banda-' + suf + '-entrada',
              'Entrada ↓ ' + (d.rate_down_fmt || '—'));
          por('med-banda-' + suf + '-entrada-total',
              'total ' + (d.total_down_fmt || '—'));
          por('med-banda-' + suf + '-saida',
              'Saída ↑ ' + (d.rate_up_fmt || '—'));
          por('med-banda-' + suf + '-saida-total',
              'total ' + (d.total_up_fmt || '—'));
          desenhar('med-grafico-' + suf, [
            {dados: d.hist_down, cor: VERDE, passo: 1},
            {dados: d.hist_up, cor: AZUL, passo: 1}], 0,
            {janelaTempo: 360});
        });
      }).catch(function(){})
      .then(function(){ medBuscando = false; });
  }

  /* ---- Alteração de card (pedido do the user): item SÓ dentro
     de Configurações, após DHCP (v23: ele mandou tirar o
     duplicado do menu principal abaixo do Guia), para
     alterar largura e altura de cada card separadamente.
     Só tamanho muda. */
  /* DNS cards discovered on this server: [{id: 'dns1', nome:
     'DNS 1 · <ip>'}, ...] — injected by the proxy at serve time. */
  var DNS_CARDS = __DNS_CARDS_JSON__;
  var CARDS_TAM = [
    {id: 'processador', nome: 'Processador'},
    {id: 'memoria', nome: 'Memória RAM'}
  ].concat(DNS_CARDS).concat([
    {id: 'consultas', nome: 'Consultas de DNS'},
    {id: 'anuncios', nome: 'Anúncios bloqueados'},
    {id: 'ameacas', nome: 'Ameaças bloqueadas'},
    {id: 'adultos', nome: 'Bloqueado sites adultos'}
  ]);
  var ALT_PADRAO = 108, ALT_MIN = 70, ALT_MAX = 300;
  var LAR_MIN = 120, LAR_MAX = 600;
  var tamanhos = {};
  var larguraColuna = 0;
  try {
    larguraColuna = parseInt(
      window.localStorage.getItem('agh-reference-card-width'), 10) || 0;
  } catch(e) {}

  function idDoTitulo(titulo){
    var t = (titulo || '').trim();
    for(var i = 0; i < CARDS_TAM.length; i++){
      if(CARDS_TAM[i].nome === t) return CARDS_TAM[i].id;
    }
    if(/consultas|dns\s*queries/i.test(t)) return 'consultas';
    if(/anúncio|anuncio/i.test(t)) return 'anuncios';
    if(/ameaça|malware/i.test(t)) return 'ameacas';
    if(/adulto|parental/i.test(t)) return 'adultos';
    return null;
  }

  /* Aplica largura/altura salvas, card a card, sem bagunçar a
     grade: quem não foi alterado fica no padrão atual. */
  function aplicarTamanhos(){
    seguro(function(){ conterGrade(gradeAtual); });
    var cols = Array.prototype.slice.call(
      document.querySelectorAll('.reference-card')).filter(function(c){
        return classeDe(c).indexOf('reference-card') >= 0;
      });
    /* v22: largura da COLUNA é medida sempre que dá (a
       coluna não muda com o tamanho salvo do card dentro
       dela). Antes só media sem tamanho salvo do
       Processador e o valor velho do localStorage (stale)
       vazava para os campos da tela de edição. */
    if(cols.length && cols[0].offsetWidth > 0){
      larguraColuna = cols[0].offsetWidth;
      try {
        window.localStorage.setItem('agh-reference-card-width',
                                    String(larguraColuna));
      } catch(e) {}
    }
    function aplicar(col, topo, id){
      if(!topo || !id) return;
      var tam = tamanhos[id] || {};
      /* v18: tamanho vale SÓ no card (topo). NUNCA na coluna,
         grade, container ou ancestral — largura fixa na
         coluna/ancestral estourava a grade fluida, cortava o
         card da direita, gerava rolagem horizontal e
         espremia header/estatísticas. max-width:100% limita
         à coluna mesmo com largura salva maior que ela. */
      if(col){
        desimp(col, 'width');
        desimp(col, 'flex');
        /* v19: coluna pode encolher (min-width:0) e nunca
           passa da grade (max-width:100%). */
        imp(col, 'min-width', '0');
        imp(col, 'max-width', '100%');
        col.style.boxSizing = 'border-box';
      }
      imp(topo, 'overflow', 'hidden');
      imp(topo, 'min-width', '0');
      topo.style.boxSizing = 'border-box';
      if(tam.largura){
        /* v19: largura salva é TETO, não força: min(258px,100%)
           encolhe com a coluna em janela menor. */
        imp(topo, 'width', 'min(' + tam.largura + 'px, 100%)');
        imp(topo, 'max-width', '100%');
      } else {
        desimp(topo, 'width');
        imp(topo, 'max-width', '100%');
      }
      if(topo && tam.altura){
        imp(topo, 'height', tam.altura + 'px');
        imp(topo, 'min-height', tam.altura + 'px');
        imp(topo, 'max-height', tam.altura + 'px');
        topo.style.boxSizing = 'border-box';
        /* Gráfico acompanha a altura salva (v16: piso de
           20px + ramo com min-height 28px esticavam o
           conteúdo acima dos a small height que ele salvou). */
        var graf = Math.max(10, Math.min(200, tam.altura - 80));
        /* v35: Processador tem altura própria fixa (34px
           na altura salva de 117px, teto 38px), igual à
           da montagem — aplicarTamanhos e temperatura
           nunca mais brigam pela altura (era o pulo). */
        var grafCpuAlt = Math.max(12,
          Math.min(38, tam.altura - 79));
        descendentes(col).forEach(function(el){
          if(el.tagName === 'CANVAS' &&
             classeDe(el).indexOf('native-reference-oculto') < 0){
            var altEl = (el.id === 'med-grafico-cpu')
              ? grafCpuAlt : graf;
            imp(el, 'height', altEl + 'px');
            imp(el, 'min-height', altEl + 'px');
            imp(el, 'max-height', altEl + 'px');
            imp(el, 'flex', '0 0 auto');
            imp(el, 'flex-shrink', '0');
            if(el.parentElement && el.parentElement !== topo &&
               el.parentElement !== col){
              imp(el.parentElement, 'min-height', '0');
              imp(el.parentElement, 'height', 'auto');
              imp(el.parentElement, 'flex-shrink', '1');
              imp(el.parentElement, 'overflow', 'hidden');
            }
          }
        });
      } else if(topo){
        /* Sem altura salva: volta ao padrão (a equalização
           cuida do min-height; aqui só sai a altura fixa e
           o gráfico volta aos 28px). */
        desimp(topo, 'height');
        desimp(topo, 'max-height');
        descendentes(col).forEach(function(el){
          if(el.tagName === 'CANVAS' &&
             classeDe(el).indexOf('native-reference-oculto') < 0){
            var altPad = (el.id === 'med-grafico-cpu')
              ? '38px' : '28px';
            imp(el, 'height', altPad);
            imp(el, 'min-height', altPad);
            imp(el, 'max-height', altPad);
            imp(el, 'flex', '0 0 auto');
            imp(el, 'flex-shrink', '0');
          }
        });
      }
    }
    cols.forEach(function(col){
      var titulo = '';
      descendentes(col).forEach(function(el){
        if(!titulo && classeDe(el)
             .indexOf('reference-card-titulo') >= 0){
          titulo = (el.textContent || '').trim();
        }
      });
      aplicar(col, col.children[0], idDoTitulo(titulo));
    });
    nativosCards.forEach(function(ramo){
      /* v18: coluna guardada ao estilizar; sem subir
         ancestral nenhum (a subida atrás de classe "col"
         aplicava a largura na página inteira). */
      var col = ramo._referenceColumn || null;
      var titulo = '';
      descendentes(ramo).forEach(function(el){
        if(!titulo && classeDe(el)
             .indexOf('native-reference-titulo') >= 0){
          titulo = (el.textContent || '').trim();
        }
      });
      aplicar(col, ramo, idDoTitulo(titulo));
    });
  }

  var ultimoTamanhos = 0;
  function buscarTamanhos(forcar){
    var agora = Date.now();
    if(!forcar && agora - ultimoTamanhos < 8000) return;
    ultimoTamanhos = agora;
    fetch('/__card-sizes', {credentials: 'same-origin'})
      .then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){
        if(d && d.tamanhos){
          tamanhos = d.tamanhos;
          aplicarTamanhos();
          seguro(function(){ sincronizarCamposTamanhos(false); });
        }
      }).catch(function(){});
  }

  /* Menu lateral real do painel: Painel; Configurações (Geral,
     DNS, Protocolos, Clientes, DHCP); Filtros (...); Registro de
     consultas; Guia de configuração; Sair. O item entra SÓ no
     submenu Configurações, logo após DHCP (v23). */
  function textoExato(el, txt){
    return !!el && (el.textContent || '').trim() === txt;
  }
  function contemTextoExato(el, txt){
    if(textoExato(el, txt)) return true;
    return descendentes(el).some(function(d){
      return textoExato(d, txt) &&
             (!d.children || d.children.length <= 2);
    });
  }
  function folhasComTexto(txt){
    var todos = document.querySelectorAll(
      'a,span,div,li,p,small,h1,h2,h3,h4,h5');
    var achados = [];
    for(var i = 0; i < todos.length; i++){
      var el = todos[i];
      if(el.closest && (el.closest('.reference-card-category') ||
         el.closest('.reference-card-category-config') ||
         el.closest('#tela-alteracao-card'))) continue;
      if(el.children && el.children.length > 2) continue;
      if(textoExato(el, txt)) achados.push(el);
    }
    return achados.filter(function(el){
      return !achados.some(function(o){
        return o !== el && el.contains(o);
      });
    });
  }
  /* Estrutura REAL do bundle (extraída do main.*.js embutido
     no binário): div.menuWrapper > nav.topMenuWrapper >
     div.menuLinkWrapper(Painel) + accordions Configurações/
     Filtros + div.menuLinkWrapper(Registro) +
     div.menuLinkWrapper(Guia); o Sair fica FORA do nav, em
     div.referenceWrapper > div.menuLinkWrapper > a#sign_out,
     filho do menuWrapper. A v12 exigia Guia e Sair irmãos no
     mesmo pai — nunca casava na tela real. */
  function ancestral(el, teste){
    var atual = el;
    for(var i = 0; i < 12 && atual; i++){
      if(teste(atual)) return atual;
      atual = atual.parentElement;
    }
    return null;
  }
  function filhoDireto(pai, descendente){
    var atual = descendente;
    while(atual && atual.parentElement !== pai){
      atual = atual.parentElement;
    }
    return atual;
  }
  /* Localiza os menus (nav) com Guia — usado só como
     fallback p/ achar o contêiner de conteúdo da tela
     (v22). NÃO insere item no menu principal (v23). */
  function acharMenusLaterais(){
    var titulosMenu = ['Painel', 'Configurações', 'Filtros',
      'Registro de consultas', 'Guia de configuração'];
    var guias = folhasComTexto('Guia de configuração');
    if(!guias.length) guias = folhasComTexto('Guia');
    var achados = [];
    for(var g = 0; g < guias.length; g++){
      var nav = ancestral(guias[g], function(el){
        return el.tagName === 'NAV';
      });
      if(nav && !achados.some(function(a){ return a.pai === nav; })){
        var wrapper = filhoDireto(nav, guias[g]);
        var conhecidos = titulosMenu.filter(function(t){
          return contemTextoExato(nav, t);
        }).length;
        if(wrapper && conhecidos >= 3){
          var filhos = Array.prototype.slice.call(nav.children);
          achados.push({pai: nav, modelo: wrapper,
                  antesDe: filhos[filhos.indexOf(wrapper) + 1] || null,
                  folhaGuia: guias[g]});
        }
      }
    }
    if(achados.length) return achados;
    /* Fallback: sem nav, entra logo após o ramo do Guia. */
    for(var g2 = 0; g2 < guias.length; g2++){
      var link = ancestral(guias[g2], function(el){
        return el.tagName === 'A';
      });
      var ramo = link && link.parentElement ? link.parentElement : null;
      if(ramo && ramo.parentElement){
        var irmaos = Array.prototype.slice
          .call(ramo.parentElement.children);
        return [{pai: ramo.parentElement, modelo: ramo,
                antesDe: irmaos[irmaos.indexOf(ramo) + 1] || null,
                folhaGuia: guias[g2]}];
      }
    }
    /* Fallback final: antes do ramo do Sair no contêiner do menu. */
    var sair = document.getElementById &&
      document.getElementById('sign_out');
    if(!sair){
      var folhas = folhasComTexto('Sair');
      sair = folhas.length ? ancestral(folhas[0], function(el){
        return el.tagName === 'A';
      }) : null;
    }
    if(sair){
      var wrapperSair = sair.parentElement;
      var ramoSair = wrapperSair && wrapperSair.parentElement
        ? wrapperSair.parentElement : null;
      if(ramoSair && ramoSair.parentElement){
        return [{pai: ramoSair.parentElement, modelo: wrapperSair,
                antesDe: ramoSair, folhaGuia: null}];
      }
    }
    return [];
  }
  function acharMenuLateral(){
    var todos = acharMenusLaterais();
    return todos.length ? todos[0] : null;
  }
  function classesSemAtivo(cls){
    return (typeof cls === 'string' ? cls : '').split(/\s+/).filter(function(c){
      return c && c !== 'active' && c !== 'show' &&
             c !== 'reference-card-category';
    }).join(' ');
  }
  function removerElemento(el){
    try { if(el.remove) el.remove(); } catch(e) {}
  }
  function estiloVisivel(el){
    imp(el, 'visibility', 'visible');
    imp(el, 'opacity', '1');
    imp(el, 'color', 'inherit');
  }

  /* v14: o the user disse que na v11 o item APARECEU nas
     Configurações e sumiu nas correções seguintes. Causa
     encontrada na v12/v13: a conferência de posição comparava
     o item com ele mesmo (antesDe = o próprio item já
     inserido), julgava "errado" e REMOVIA/reinseria o item a
     cada conferência do vigia — na tela real ele nunca ficava
     estável/visível. Correção: (1) item restaurado DENTRO de
     Configurações (submenu, após DHCP, clone do vizinho como
     na v11). A garantia fixa da v14 foi removida na v15
     (sobrepunha o logotipo) e o item do menu principal
     abaixo do Guia foi removido na v23 (decisão do the user:
     só nas Configurações). */
  function cloneProfundo(el){
    var c = document.createElement((el.tagName || 'div').toLowerCase());
    definirClasse(c, classesSemAtivo(classeDe(el)));
    try { if(el.style && el.style.cssText) c.style.cssText = el.style.cssText; }
    catch(e) {}
    if(!el.children || !el.children.length){
      c.textContent = el.textContent || '';
    } else {
      Array.prototype.slice.call(el.children).forEach(function(f){
        c.appendChild(cloneProfundo(f));
      });
    }
    return c;
  }
  function prepararClone(item, classeExtra){
    item.className = (classeDe(item) + ' ' + classeExtra).trim();
    var folhas = descendentes(item).filter(function(el){
      return !el.children || !el.children.length;
    });
    var trocado = false;
    folhas.forEach(function(el){
      var t = (el.textContent || '').trim();
      if(!t) return;
      if(!trocado){ el.textContent = 'Alteração de card'; trocado = true;
                    estiloVisivel(el); }
      else el.textContent = '';
    });
    if(!trocado){
      var s = document.createElement('span');
      s.textContent = 'Alteração de card';
      estiloVisivel(s);
      item.appendChild(s);
    }
    descendentes(item).concat([item]).forEach(function(el){
      if(el.removeAttribute){
        el.removeAttribute('href'); el.removeAttribute('id');
      }
      el.id = '';
    });
    estiloVisivel(item);
    imp(item, 'display', 'block');
    item.style.cursor = 'pointer';
    item.onclick = function(ev){
      if(ev && ev.preventDefault) ev.preventDefault();
      abrirTelaCard();
      return false;
    };
    return item;
  }
  /* Tira a classe hashed de "ativo" do link clonado:
     ficam só as classes comuns com um link vizinho inativo. */
  function tirarAtivo(item, ramoRef){
    if(!ramoRef) return;
    var link = descendentes(item).filter(function(el){
      return el.tagName === 'A'; })[0];
    var ref = descendentes(ramoRef).filter(function(el){
      return el.tagName === 'A'; })[0];
    if(!link || !ref) return;
    var comuns = classeDe(link).split(/\s+/).filter(function(c){
      return c && classeDe(ref).split(/\s+/).indexOf(c) >= 0;
    });
    if(comuns.length) link.className = comuns.join(' ');
  }
  function ramoDoTexto(txt){
    var todos = ramosDoTexto(txt);
    return todos.length ? todos[0] : null;
  }
  /* v21: todos os ramos com o texto dentro de um NAV (submenu
     visível E duplicado oculto). Sem NAV, todos os ramos. */
  function ramosDoTexto(txt){
    var folhas = folhasComTexto(txt);
    var ramos = [];
    for(var i = 0; i < folhas.length; i++){
      var link = ancestral(folhas[i], function(el){
        return el.tagName === 'A';
      });
      var ramo = link && link.parentElement ? link.parentElement : null;
      if(ramo && ramo.parentElement &&
         ramos.indexOf(ramo) < 0) ramos.push(ramo);
    }
    var noNav = ramos.filter(function(r){
      return !!ancestral(r, function(el){
        return el.tagName === 'NAV';
      });
    });
    return noNav.length ? noNav : ramos;
  }
  /* (1) Dentro de Configurações: após o DHCP do submenu.
     Se o submenu estiver fechado/desmontado, entra quando abrir. */
  function montarItemConfig(){
    var existentes = Array.prototype.slice.call(
      document.querySelectorAll('.reference-card-category-config'))
      .filter(function(el){
        return classeDe(el)
          .indexOf('reference-card-category-config') >= 0;
      });
    var ramosDhcp = ramosDoTexto('DHCP');
    if(!ramosDhcp.length) return;
    var pais = ramosDhcp.map(function(r){ return r.parentElement; });
    /* Item em pai que não é mais submenu: apaga. Nos pais
       certos, um por pai (duplicado no mesmo pai: apaga). */
    var porPai = [];
    existentes.forEach(function(el){
      var idx = pais.indexOf(el.parentElement);
      if(idx >= 0 && !porPai[idx]) porPai[idx] = el;
      else removerElemento(el);
    });
    ramosDhcp.forEach(function(ramoDhcp, idx){
      var pai = pais[idx];
      /* Contêiner do submenu com altura inline em px (animação
         do accordion medida sem o nosso item) recortaria o
         item: destrava SEM !important, p/ fechar continuar
         podendo sobrescrever. */
      try {
        if(pai.style){
          if(/px$/.test(pai.style.height || ''))
            pai.style.height = 'auto';
          if(/px$/.test(pai.style.maxHeight || ''))
            pai.style.maxHeight = 'none';
        }
      } catch(e) {}
      var irmaos = Array.prototype.slice.call(pai.children);
      var proximo = irmaos[irmaos.indexOf(ramoDhcp) + 1] || null;
      var item = porPai[idx];
      if(item){
        /* Já logo após o DHCP: estável, não mexe. Fora do
           lugar: move uma vez (não remove/reinsere em loop). */
        if(proximo !== item){
          if(proximo) pai.insertBefore(item, proximo);
          else pai.appendChild(item);
        }
        return;
      }
      item = prepararClone(cloneProfundo(ramoDhcp),
                           'reference-card-category-config');
      tirarAtivo(item, ramoDoTexto('Geral'));
      if(proximo) pai.insertBefore(item, proximo);
      else pai.appendChild(item);
    });
  }
  /* (2) v23: SEM item no menu principal. O the user mandou
     tirar o duplicado abaixo do Guia — fica só o de dentro
     de Configurações. Apaga qualquer item antigo já
     injetado lá (classe .reference-card-category sem -config),
     em qualquer menu, visível ou duplicado/oculto, a cada
     conferência do vigia. O item do submenu
     (.reference-card-category-config) NÃO é tocado. */
  function removerItemMenuPrincipal(){
    Array.prototype.slice.call(
      document.querySelectorAll('.reference-card-category'))
      .forEach(function(el){
        var cls = classeDe(el);
        if(cls.indexOf('reference-card-category') >= 0 &&
           cls.indexOf('reference-card-category-config') < 0){
          removerElemento(el);
        }
      });
  }
  function visivelDeVerdade(el){
    if(!el) return false;
    try {
      if(window.getComputedStyle){
        var cs = window.getComputedStyle(el);
        if(cs.display === 'none' || cs.visibility === 'hidden' ||
           cs.opacity === '0') return false;
      }
      if(el.getBoundingClientRect){
        var r = el.getBoundingClientRect();
        if(r.width < 40 || r.height < 10) return false;
      }
    } catch(e) {}
    return true;
  }
  /* v15: SEM garantia fixa/overlay (a v14 sobrepunha o
     logotipo). v23: SEM item no menu principal abaixo do
     Guia (decisão do the user). Fica SÓ o item dentro de
     Configurações, após DHCP. Botão fixo antigo e item
     antigo do menu principal são apagados pelo vigia. */
  function montarCategoriaCard(){
    try {
      var fixoAntigo = document.getElementById(
        'reference-card-category-fixo');
      if(fixoAntigo) removerElemento(fixoAntigo);
    } catch(e) {}
    try { montarItemConfig(); } catch(e) {}
    try { removerItemMenuPrincipal(); } catch(e) {}
  }

  function campoNumero(id, valor){
    var inp = document.createElement('input');
    inp.id = id;
    inp.type = 'number';
    inp.value = valor;
    inp.style.width = '90px';
    inp.style.padding = '4px 6px';
    inp.style.marginLeft = '6px';
    inp.style.background = 'transparent';
    inp.style.color = 'inherit';
    inp.style.border = '1px solid rgba(128,128,128,.45)';
    inp.style.borderRadius = '6px';
    /* v22: edição em curso não é sobrescrita pela
       sincronização com os valores salvos. */
    inp.oninput = function(){ camposCardEditados = true; };
    inp.onchange = function(){ camposCardEditados = true; };
    return inp;
  }

  /* v22: tela DENTRO do conteúdo principal, no padrão das
     outras Configurações — NÃO overlay. Layout real do
     painel (bundle): layout flex > div#menu (sidebar) +
     div de conteúdo (width:100%, coluna, página + rodapé).
     A v20 mantinha position:fixed deslocado para a direita
     do menu e, quando o primeiro menu achado era o
     duplicado/oculto, o deslocamento zerava e a tela
     cobria a janela inteira com o menu sumido (tela real).
     Agora a tela é montada em fluxo normal dentro do
     contêiner de conteúdo (irmão do #menu), escondendo só
     os filhos dele e restaurando ao Voltar/Esc/clique no
     menu/hash. O vigia (montar) garante a tela no conteúdo
     sem duplicar se o redesenho trocar o contêiner, e não
     mexe na grade escondida enquanto ela está aberta.
     Campos: busca os tamanhos salvos ANTES de montar —
     antes abria com o estado velho em memória/localStorage
     (stale sizes na tela com the saved sizes salvos no servidor)
     e um Salvar por cima apagaria o que ele escolheu. */
  var telaCardAberta = false;
  var telaCardEl = null;
  var conteudoPrincipal = null;
  var filhosOcultos = [];
  var camposCardEditados = false;
  var aberturaCardSeq = 0;

  function acharConteudoPrincipal(){
    var menuRaiz = document.getElementById &&
      document.getElementById('menu');
    var candidatos = [];
    function avaliar(el, bonus){
      if(!el || el === menuRaiz ||
         el.id === 'tela-alteracao-card') return;
      if(menuRaiz && el.contains && el.contains(menuRaiz)) return;
      var score = bonus + (el.offsetWidth || 0) +
        Math.min((el.textContent || '').length, 2000) / 10;
      if(gradeAtual && el.contains && el.contains(gradeAtual)){
        score += 100000;
      }
      candidatos.push({el: el, score: score});
    }
    if(menuRaiz && menuRaiz.parentElement){
      Array.prototype.slice.call(menuRaiz.parentElement.children)
        .forEach(function(el){ avaliar(el, 10000); });
    }
    if(!candidatos.length){
      /* Genérico: sobe a partir do nav procurando um irmão
         de conteúdo que não contenha o menu. */
      var achado = acharMenuLateral();
      var atual = achado ? achado.pai : null;
      for(var nivel = 0; nivel < 10 && atual &&
          atual.parentElement; nivel++){
        var pai = atual.parentElement;
        Array.prototype.slice.call(pai.children)
          .forEach(function(el){
            if(el !== atual &&
               !(el.contains && achado &&
                 el.contains(achado.pai))){
              avaliar(el, 1000 - nivel * 10);
            }
          });
        atual = pai;
      }
    }
    if(!candidatos.length) return null;
    candidatos.sort(function(a, b){ return b.score - a.score; });
    return candidatos[0].el;
  }
  function ocultarFilhosConteudo(conteudo){
    if(!conteudo || conteudo === document.body) return;
    Array.prototype.slice.call(conteudo.children || [])
      .forEach(function(el){
        if(el.id === 'tela-alteracao-card') return;
        if(filhosOcultos.some(function(r){ return r.el === el; })){
          return;
        }
        filhosOcultos.push({
          el: el,
          display: el.style ? (el.style.display || '') : '',
          prioridade: (el.style &&
            el.style.getPropertyPriority)
            ? el.style.getPropertyPriority('display') : ''
        });
        imp(el, 'display', 'none');
      });
  }
  function restaurarFilhosOcultos(){
    filhosOcultos.forEach(function(r){
      if(!r.el || !r.el.style) return;
      if(r.display){
        if(r.el.style.setProperty){
          try {
            r.el.style.setProperty('display', r.display,
                                   r.prioridade || '');
          } catch(e) { r.el.style.display = r.display; }
        } else {
          r.el.style.display = r.display;
        }
      } else {
        desimp(r.el, 'display');
      }
    });
    filhosOcultos = [];
  }
  function telasCardExistentes(){
    if(!document.body) return [];
    return descendentes(document.body).filter(function(el){
      return el.id === 'tela-alteracao-card';
    });
  }
  function fecharTelaCard(){
    telaCardAberta = false;
    aberturaCardSeq++;
    telasCardExistentes().forEach(removerElemento);
    if(telaCardEl) removerElemento(telaCardEl);
    telaCardEl = null;
    restaurarFilhosOcultos();
    conteudoPrincipal = null;
    camposCardEditados = false;
  }
  /* Vigia: se o redesenho trocar/remover o contêiner de
     conteúdo com a tela aberta, recoloca a MESMA tela (os
     campos/edição sobrevivem) no conteúdo novo, escondendo
     os filhos dele, sem duplicar. Menu fora da tela intacto. */
  function garantirTelaCard(){
    if(!telaCardAberta) return;
    var conteudo = acharConteudoPrincipal();
    if(!conteudo) return;
    var existentes = telasCardExistentes();
    var tela = telaCardEl || existentes[0] || null;
    existentes.forEach(function(el){
      if(el !== tela) removerElemento(el);
    });
    if(tela && tela.parentElement === conteudo){
      conteudoPrincipal = conteudo;
      ocultarFilhosConteudo(conteudo);
      return;
    }
    restaurarFilhosOcultos();
    if(tela){
      conteudo.appendChild(tela);
      telaCardEl = tela;
      conteudoPrincipal = conteudo;
      ocultarFilhosConteudo(conteudo);
    } else {
      montarTelaCard(conteudo);
    }
  }
  function medirLarguraColuna(){
    var cols = Array.prototype.slice.call(
      document.querySelectorAll('.reference-card')).filter(
      function(c){
        return classeDe(c).indexOf('reference-card') >= 0;
      });
    var w = cols.length ? (cols[0].offsetWidth || 0) : 0;
    if(!w && gradeAtual && gradeAtual.children &&
       gradeAtual.children[0]){
      w = gradeAtual.children[0].offsetWidth || 0;
    }
    if(w > 0){
      larguraColuna = w;
      try {
        window.localStorage.setItem('agh-reference-card-width',
                                    String(w));
      } catch(e) {}
    }
    return larguraColuna;
  }
  function sincronizarCamposTamanhos(forcar){
    if(!telaCardAberta) return;
    if(camposCardEditados && !forcar) return;
    medirLarguraColuna();
    CARDS_TAM.forEach(function(card){
      var tam = tamanhos[card.id] || {};
      var lar = document.getElementById(
        'tam-' + card.id + '-largura');
      var alt = document.getElementById(
        'tam-' + card.id + '-altura');
      if(lar) lar.value = tam.largura || larguraColuna || '';
      if(alt) alt.value = tam.altura || ALT_PADRAO;
    });
  }
  var fechamentoRegistrado = false;
  function registrarFechamentoTela(){
    if(fechamentoRegistrado) return;
    fechamentoRegistrado = true;
    try {
      document.addEventListener('keydown', function(ev){
        if(ev && (ev.key === 'Escape' || ev.key === 'Esc')){
          fecharTelaCard();
        }
      });
      /* Clique em outro item do menu fecha e restaura o
         conteúdo (a navegação do painel acontece em
         seguida, sem ficar preso). Clique dentro da tela
         ou no nosso item não fecha. */
      document.addEventListener('click', function(ev){
        if(!telaCardAberta || !ev || !ev.target) return;
        var alvo = ev.target;
        if(ancestral(alvo, function(el){
          return el === telaCardEl ||
            el.id === 'tela-alteracao-card' ||
            classeDe(el).indexOf('reference-card-category') >= 0;
        })) return;
        if(ancestral(alvo, function(el){
          return el.tagName === 'NAV';
        })) fecharTelaCard();
      }, true);
    } catch(e) {}
    try {
      window.addEventListener('hashchange', function(){
        fecharTelaCard();
      });
    } catch(e) {}
  }

  function abrirTelaCard(){
    registrarFechamentoTela();
    if(telaCardAberta){
      garantirTelaCard();
      if(!camposCardEditados) buscarTamanhos(true);
      return;
    }
    var seq = ++aberturaCardSeq;
    var feito = false;
    function abrir(){
      if(feito || seq !== aberturaCardSeq) return;
      feito = true;
      telaCardAberta = true;
      camposCardEditados = false;
      medirLarguraColuna();
      var conteudo = acharConteudoPrincipal() || document.body;
      montarTelaCard(conteudo);
    }
    /* Valores salvos reais primeiro; se a busca demorar ou
       falhar, abre com o que tem (e a sincronização corrige
       os campos sem apagar edição em curso). */
    try {
      fetch('/__card-sizes', {credentials: 'same-origin'})
        .then(function(r){ return r.ok ? r.json() : null; })
        .then(function(d){
          if(d && d.tamanhos){
            tamanhos = d.tamanhos;
            ultimoTamanhos = Date.now();
            aplicarTamanhos();
          }
          abrir();
        }).catch(abrir);
      setTimeout(abrir, 1500);
    } catch(e) { abrir(); }
  }

  function montarTelaCard(conteudo){
    telasCardExistentes().forEach(removerElemento);
    if(telaCardEl) removerElemento(telaCardEl);
    var tela = document.createElement('div');
    tela.id = 'tela-alteracao-card';
    /* Em fluxo, dentro do conteúdo: nada de fixed/overlay,
       sem cobrir o menu, sem rolagem própria. Padding e
       largura no padrão da página do painel (container
       max 1152px, padding 48px 24px 72px). */
    tela.style.position = 'static';
    tela.style.width = '100%';
    tela.style.maxWidth = '100%';
    tela.style.minWidth = '0';
    tela.style.boxSizing = 'border-box';
    tela.style.background = 'transparent';
    tela.style.color = 'inherit';
    tela.style.padding = '48px 24px 72px';
    var caixa = document.createElement('div');
    caixa.style.maxWidth = '1152px';
    caixa.style.margin = '0 auto';
    caixa.style.width = '100%';
    caixa.style.boxSizing = 'border-box';
    tela.appendChild(caixa);
    var h = document.createElement('h2');
    h.textContent = 'Alteração de card';
    h.style.margin = '0 0 12px';
    h.style.fontSize = '1.75rem';
    h.style.fontWeight = '600';
    caixa.appendChild(h);
    var nota = document.createElement('p');
    nota.textContent = 'Largura e altura de cada card, separadamente. ' +
      'Altura entre ' + ALT_MIN + ' e ' + ALT_MAX + ' px, largura entre ' +
      LAR_MIN + ' e ' + LAR_MAX + ' px. Padrão: altura ' + ALT_PADRAO +
      ' px e largura da coluna.';
    caixa.appendChild(nota);
    CARDS_TAM.forEach(function(card){
      var tam = tamanhos[card.id] || {};
      var bloco = document.createElement('div');
      bloco.className = 'alteracao-card-bloco';
      bloco.style.padding = '10px 0';
      bloco.style.borderBottom = '1px solid rgba(128,128,128,.35)';
      var nome = document.createElement('div');
      nome.textContent = card.nome;
      nome.style.fontWeight = '600';
      nome.style.marginBottom = '6px';
      bloco.appendChild(nome);
      var rotL = document.createElement('label');
      rotL.textContent = 'Largura (px)';
      rotL.appendChild(campoNumero('tam-' + card.id + '-largura',
        tam.largura || larguraColuna || ''));
      bloco.appendChild(rotL);
      var rotA = document.createElement('label');
      rotA.textContent = 'Altura (px)';
      rotA.style.marginLeft = '18px';
      rotA.appendChild(campoNumero('tam-' + card.id + '-altura',
        tam.altura || ALT_PADRAO));
      bloco.appendChild(rotA);
      caixa.appendChild(bloco);
    });
    var msg = document.createElement('div');
    msg.id = 'alteracao-card-msg';
    msg.style.margin = '12px 0';
    msg.style.fontWeight = '600';
    caixa.appendChild(msg);
    function botao(texto, acao){
      var b = document.createElement('button');
      b.type = 'button';
      b.textContent = texto;
      b.style.marginRight = '10px';
      b.style.padding = '6px 14px';
      b.style.cursor = 'pointer';
      b.style.background = 'transparent';
      b.style.color = 'inherit';
      b.style.border = '1px solid rgba(128,128,128,.45)';
      b.style.borderRadius = '6px';
      b.onclick = acao;
      caixa.appendChild(b);
      return b;
    }
    botao('Salvar', function(){
      medirLarguraColuna();
      var novos = {};
      for(var i = 0; i < CARDS_TAM.length; i++){
        var card = CARDS_TAM[i];
        var lar = document.getElementById('tam-' + card.id + '-largura');
        var alt = document.getElementById('tam-' + card.id + '-altura');
        var vLar = lar && lar.value !== '' ? parseInt(lar.value, 10) : null;
        var vAlt = alt && alt.value !== '' ? parseInt(alt.value, 10) : null;
        if(vLar !== null && (isNaN(vLar) || vLar < LAR_MIN || vLar > LAR_MAX)){
          msg.textContent = 'Aviso: largura de "' + card.nome +
            '" fora do limite (' + LAR_MIN + ' a ' + LAR_MAX + ' px).';
          return;
        }
        if(vAlt !== null && (isNaN(vAlt) || vAlt < ALT_MIN || vAlt > ALT_MAX)){
          msg.textContent = 'Aviso: altura de "' + card.nome +
            '" fora do limite (' + ALT_MIN + ' a ' + ALT_MAX + ' px).';
          return;
        }
        var entrada = {};
        if(vLar !== null && vLar !== larguraColuna) entrada.largura = vLar;
        if(vAlt !== null && vAlt !== ALT_PADRAO) entrada.altura = vAlt;
        if(entrada.largura || entrada.altura) novos[card.id] = entrada;
      }
      fetch('/__card-sizes', {
        method: 'POST', credentials: 'same-origin',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({tamanhos: novos})
      }).then(function(r){ return r.ok ? r.json() : null; })
        .then(function(d){
          if(!d){ msg.textContent = 'Não salvou. Confere se está logado.'; return; }
          tamanhos = d.tamanhos || novos;
          camposCardEditados = false;
          aplicarTamanhos();
          sincronizarCamposTamanhos(true);
          msg.textContent = 'Salvo! Vale na página inicial e em qualquer aparelho.';
        }).catch(function(){
          msg.textContent = 'Não salvou. Tenta de novo.';
        });
    });
    botao('Voltar ao padrão', function(){
      fetch('/__card-sizes', {
        method: 'POST', credentials: 'same-origin',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({reset: true})
      }).then(function(r){ return r.ok ? r.json() : null; })
        .then(function(d){
          if(!d){ msg.textContent = 'Não voltou ao padrão.'; return; }
          tamanhos = {};
          camposCardEditados = false;
          sincronizarCamposTamanhos(true);
          aplicarTamanhos();
          equalizar();
          msg.textContent = 'Voltou ao padrão: altura ' + ALT_PADRAO +
            ' px e largura da coluna em todos.';
        }).catch(function(){
          msg.textContent = 'Não voltou ao padrão.';
        });
    });
    botao('Voltar', function(){
      fecharTelaCard();
      try {
        if(window.location &&
           window.location.hash !== '#/dashboard'){
          window.location.hash = '#/dashboard';
        }
      } catch(e) {}
    });
    conteudo.appendChild(tela);
    telaCardEl = tela;
    conteudoPrincipal = conteudo;
    ocultarFilhosConteudo(conteudo);
  }

  /* Vigia permanente: cobre login, navegação da SPA (sair e voltar
     para a página inicial) e redesenhos do React, sem duplicar. */
  var agendado = null;
  function conferir(){
    if(agendado) return;
    agendado = setTimeout(function(){ agendado = null;
      seguro(function(){ montar(); }); }, 250);
  }
  if(window.MutationObserver && document.body){
    new MutationObserver(conferir)
      .observe(document.body, {childList: true, subtree: true});
  }
  if(window.addEventListener){
    window.addEventListener('resize', function(){
      seguro(function(){ equalizar(); });
      seguro(function(){ aplicarTamanhos(); });
    });
  }
  setInterval(function(){ seguro(function(){ montar(); }); }, 2000);
  /* v21: vigia dedicado do menu (700ms) — redesenho do React
     que apaga o item é corrigido quase na hora, sem esperar
     o montar geral e sem derrubar os cards. */
  setInterval(function(){
    seguro(function(){ montarCategoriaCard(); });
  }, 700);
  /* v41: todos os medidores de 1 em 1 segundo (só
     dashboard; temperatura vem junto no mesmo fetch). */
  setInterval(function(){ seguro(function(){ atualizar(); }); }, 1000);
  seguro(function(){ montar(); });
})();
</script>
"""
SCRIPT = SCRIPT.replace(
    "__DNS_CARDS_JSON__",
    json.dumps([{"id": key, "nome": title}
                for key, title in zip(DNS_KEYS, DNS_TITLES)],
               ensure_ascii=False))

_lock = threading.Lock()
_estado = {"ts": 0.0, "data": None}
_hist = {"cpu": [], "cpu_srv": [], "ram": [], "temp": [],
         **{f"{key}_{direction}": []
            for key in DNS_KEYS for direction in ("down", "up")}}
_temp_extremos = {"min": None, "max": None}
_temp_estado = {"ts": 0.0, "data": None}  # 1 s cache
_prev_contadores = {}     # sufixo -> (ts, entrada_bytes, saida_bytes)
_janela_contadores = {}   # v41: snapshots p/ taxa DNS móvel de 5 s
_container_prev = {"ts": None, "cpu_usec": None}
_cgroup_cache = {"path": None, "ts": 0.0}
_docker_fallback = {"ts": 0.0, "cpu": None, "ram_bytes": None,
                    "ram_fmt": None}
_ultima_garantia_nft = {"ts": 0.0, "ok": False}
_ultimo_salvar_hist = {"ts": 0.0}

# ---- Persisted chart history across proxy restarts ----
# Without this, a restart showed the fixed-window lines
# squeezed into a short stretch on the right, widening
# slowly as history accumulated. The file holds only chart
# aggregates (no domains/secrets), written atomically on
# each 5 s sample and reloaded on startup; downtime longer
# than the 6 min window discards the stale history.
HISTORICO_FILE = os.environ.get(
    "AGH_HISTORY_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "history-metrics.json"))
_JANELA_S = 360  # janela dos gráficos fixos (6 min)


def _serie_valida(valores, teto, limite):
    if not isinstance(valores, list):
        return []
    saida = []
    for v in valores:
        if (isinstance(v, (int, float))
                and not isinstance(v, bool)
                and v == v and abs(v) != float("inf")
                and 0 <= v <= teto):
            saida.append(round(float(v), 3))
    return saida[-limite:]


def _salvar_historico(forcar=False):
    # v41: amostragem de 1 s, mas disco só a cada 5 s.
    agora = time.time()
    if not forcar and agora - _ultimo_salvar_hist["ts"] < 5:
        return False
    _ultimo_salvar_hist["ts"] = agora
    try:
        with _lock:
            dados = {"ts": agora, "passo": AMOSTRA_S,
                     "hist": {k: list(v)
                              for k, v in _hist.items()},
                     "temp_extremos": dict(_temp_extremos)}
        tmp = HISTORICO_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(dados, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, HISTORICO_FILE)
        return True
    except OSError:
        return False


def _carregar_historico(agora=None):
    """Reload saved history. Downtime longer than the window
    discards it (stale data is never shown as recent);
    short downtime trims points that aged out of the
    window so the old shape never compresses."""
    agora = time.time() if agora is None else agora
    try:
        with open(HISTORICO_FILE, encoding="utf-8") as f:
            dados = json.load(f)
        idade = agora - float(dados["ts"])
        bruto = dados["hist"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    if idade < 0 or idade > _JANELA_S or not isinstance(bruto, dict):
        return False
    # v41: arquivo antigo (sem "passo") era 5 s/ponto;
    # expande repetindo cada ponto 5x p/ preservar a
    # duração/forma na janela de 360 s (temperatura já
    # era 1 s). Arquivo novo: passo=1, sem expansão.
    passo_salvo = dados.get("passo", 5)
    corte = int(idade // AMOSTRA_S)
    corte_1s = int(idade // TEMP_S)
    with _lock:
        for chave in list(_hist):
            if chave == "temp":
                serie = _serie_valida(bruto.get(chave), 150,
                                      TEMP_HIST_MAX)
                _hist[chave] = serie[corte_1s:] if corte_1s else serie
            elif chave == "ram":
                serie = _serie_valida(bruto.get(chave), 1e7,
                                      HIST_MAX)
                if passo_salvo == 5:
                    serie = [v for v in serie
                             for _ in range(5)][-HIST_MAX:]
                _hist[chave] = serie[corte:] if corte else serie
            elif chave in ("cpu", "cpu_srv"):
                serie = _serie_valida(bruto.get(chave), 10000,
                                      HIST_MAX)
                if passo_salvo == 5:
                    serie = [v for v in serie
                             for _ in range(5)][-HIST_MAX:]
                _hist[chave] = serie[corte:] if corte else serie
            else:  # per-address traffic rates (B/s)
                serie = _serie_valida(bruto.get(chave), 1e12,
                                      HIST_MAX)
                if passo_salvo == 5:
                    serie = [v for v in serie
                             for _ in range(5)][-HIST_MAX:]
                _hist[chave] = serie[corte:] if corte else serie
        extremos = dados.get("temp_extremos") or {}
        for lado in ("min", "max"):
            v = extremos.get(lado)
            if isinstance(v, (int, float)) and -20 <= v <= 150:
                _temp_extremos[lado] = float(v)
    return True


_carregar_historico()
_cpu_prev = {"total": None, "idle": None}
_auth_cache = {}


def _parse_size(s):
    units = {"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9,
             "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}
    try:
        num = float("".join(c for c in s if c.isdigit() or c == "."))
        unit = "".join(c for c in s if c.isalpha())
        return num * units.get(unit, 1)
    except ValueError:
        return None


def _fmt_bytes(n):
    if n is None:
        return "—"
    for unit, div in [("GB", 1e9), ("MB", 1e6), ("kB", 1e3)]:
        if n >= div:
            return f"{n / div:.2f} {unit}".replace(".", ",")
    return f"{int(n)} B"


def _fmt_pct(v):
    if v is None:
        return "—"
    return f"{v:.2f}%".replace(".", ",") if v < 10 else f"{v:.0f}%"


def _host_cpu_pct():
    """Uso de CPU do servidor (%) desde a última medição."""
    try:
        with open("/proc/stat") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
    except (OSError, ValueError):
        return None
    total = sum(parts)
    idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
    with _lock:
        prev_total, prev_idle = _cpu_prev["total"], _cpu_prev["idle"]
        _cpu_prev.update(total=total, idle=idle)
    if prev_total is None or total <= prev_total:
        return None
    return max(0.0, 100 * (1 - (idle - prev_idle) / (total - prev_total)))


def _host_ram():
    """RAM do servidor: usado / total (texto)."""
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                key, _, rest = line.partition(":")
                if key in ("MemTotal", "MemAvailable"):
                    info[key] = int(rest.split()[0]) * 1024
        usado = info["MemTotal"] - info["MemAvailable"]
        return f"{_fmt_bytes(usado)} de {_fmt_bytes(info['MemTotal'])}"
    except (OSError, ValueError, KeyError):
        return "—"



def _temperature_block(temp, hist, minimo, maximo, ts):
    if temp is None:
        return {"current": None, "current_fmt": "—", "min": None,
                "max": None, "min_fmt": "—", "max_fmt": "—",
                "cores": [], "source": None, "hist": [],
                "ts": ts}
    return {"current": temp["current"],
            "current_fmt": _fmt_temp(temp["current"]),
            "min": minimo, "max": maximo,
            "min_fmt": _fmt_temp(minimo),
            "max_fmt": _fmt_temp(maximo),
            "cores": temp["cores"], "source": temp["source"],
            "hist": hist, "ts": ts}


def _sample_temperature():
    """Lightweight sysfs-only sample (no subprocesses)."""
    agora = time.time()
    temp = _server_temperature()
    with _lock:
        if temp is not None:
            current = temp["current"]
            _hist["temp"] = (_hist.get("temp", [])
                             + [round(current, 3)])[-TEMP_HIST_MAX:]
            if (_temp_extremos["min"] is None
                    or current < _temp_extremos["min"]):
                _temp_extremos["min"] = current
            if (_temp_extremos["max"] is None
                    or current > _temp_extremos["max"]):
                _temp_extremos["max"] = current
        bloco = _temperature_block(
            temp, list(_hist.get("temp", [])),
            _temp_extremos["min"], _temp_extremos["max"], agora)
        _temp_estado.update(ts=agora, data=bloco)
    return bloco


def temperature_now():
    with _lock:
        if _temp_estado["data"] is not None:
            return _temp_estado["data"]
    return _sample_temperature()


def _cgroup_container():
    """Caminho cgroup v2 do container (cache 60 s).

    Leitura leve p/ amostrar CPU/RAM a cada 1 s sem rodar
    `docker stats` (processo pesado) a cada segundo."""
    agora = time.time()
    if (_cgroup_cache["path"]
            and agora - _cgroup_cache["ts"] < 60
            and os.path.exists(os.path.join(
                _cgroup_cache["path"], "cpu.stat"))):
        return _cgroup_cache["path"]
    caminho = None
    try:
        r = subprocess.run(
            ["docker", "inspect", "-f", "{{.Id}}", CONTAINER],
            capture_output=True, text=True, timeout=8)
        cid = r.stdout.strip()
        if r.returncode == 0 and re.fullmatch(r"[0-9a-f]{12,64}", cid):
            for cand in (
                    f"/sys/fs/cgroup/system.slice/docker-{cid}.scope",
                    f"/sys/fs/cgroup/docker/{cid}",
                    f"/sys/fs/cgroup/docker-{cid}.scope"):
                if os.path.exists(os.path.join(cand, "cpu.stat")):
                    caminho = cand
                    break
    except (OSError, subprocess.TimeoutExpired):
        caminho = None
    _cgroup_cache.update(path=caminho, ts=agora)
    return caminho


def _host_ram_total():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def _ler_container_cgroup(agora):
    """(cpu_pct, ram_bytes, ram_fmt) via cgroup, ou None.

    CPU % no mesmo significado do docker stats (% de um
    núcleo; pode passar de 100 em vários núcleos). RAM =
    memory.current - inactive_file, igual ao docker stats."""
    base = _cgroup_container()
    if not base:
        return None
    try:
        cpu_usec = None
        with open(os.path.join(base, "cpu.stat")) as f:
            for line in f:
                if line.startswith("usage_usec "):
                    cpu_usec = int(line.split()[1])
                    break
        with open(os.path.join(base, "memory.current")) as f:
            atual = int(f.read().strip())
        inativo = 0
        try:
            with open(os.path.join(base, "memory.stat")) as f:
                for line in f:
                    if line.startswith("inactive_file "):
                        inativo = int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pass
        limite = None
        try:
            with open(os.path.join(base, "memory.max")) as f:
                bruto = f.read().strip()
            limite = None if bruto == "max" else int(bruto)
        except (OSError, ValueError):
            limite = None
    except (OSError, ValueError, IndexError):
        _cgroup_cache.update(path=None, ts=0.0)
        return None
    if cpu_usec is None:
        return None
    ram_bytes = max(0, atual - inativo)
    limite = limite or _host_ram_total()
    cpu = None
    with _lock:
        prev_ts = _container_prev["ts"]
        prev_cpu = _container_prev["cpu_usec"]
        _container_prev.update(ts=agora, cpu_usec=cpu_usec)
    if prev_ts is not None and agora > prev_ts \
            and cpu_usec >= prev_cpu:
        cpu = ((cpu_usec - prev_cpu) / 1e6) / (agora - prev_ts) * 100
    if limite:
        pct = f"{ram_bytes / limite * 100:.2f}%".replace(".", ",")
        ram_fmt = f"{ram_bytes / 1048576:.1f}MiB ({pct})"
    else:
        ram_fmt = f"{ram_bytes / 1048576:.1f}MiB"
    return cpu, ram_bytes, ram_fmt


def _ler_container(agora):
    """CPU/RAM do container a cada 1 s, leve: cgroup direto;
    `docker stats` só como reserva, no máximo a cada 15 s
    (valor em cache entre uma reserva e outra)."""
    lido = _ler_container_cgroup(agora)
    if lido is not None:
        return lido
    if agora - _docker_fallback["ts"] >= 15:
        _docker_fallback["ts"] = agora
        try:
            out = subprocess.run(
                ["docker", "stats", "--no-stream", "--format",
                 "{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}", CONTAINER],
                capture_output=True, text=True,
                timeout=10).stdout.strip()
            cpu_s, mem, mem_perc = [x.strip()
                                    for x in out.split("|")]
            _docker_fallback.update(
                cpu=float(cpu_s.rstrip("%")),
                ram_bytes=_parse_size(mem.split("/")[0].strip()),
                ram_fmt=(f"{mem.split('/')[0].strip()} "
                         f"({mem_perc.replace('.', ',')})"))
        except (OSError, subprocess.TimeoutExpired, ValueError):
            pass
    if _docker_fallback["ram_bytes"] is None:
        return None
    return (_docker_fallback["cpu"],
            _docker_fallback["ram_bytes"],
            _docker_fallback["ram_fmt"])


def _taxa_dns_movel(suf, agora, entrada, saida):
    """Taxa entrada/saída em janela móvel de ~5 s.

    Amostrando a cada 1 s, a taxa crua de 1 s é nervosa
    demais (0, pico, 0...). A janela móvel suaviza sem
    mexer em ponto antigo: cada ponto novo é a média dos
    últimos ~5 s de contadores. Totais seguem exatos."""
    if entrada is None or saida is None:
        return None, None
    with _lock:
        janela = _janela_contadores.setdefault(suf, [])
        if janela and (entrada < janela[-1][1]
                       or saida < janela[-1][2]):
            janela.clear()  # contador zerou (reboot/troca)
        janela.append((agora, entrada, saida))
        while len(janela) > 1 and janela[0][0] < agora - 5:
            janela.pop(0)
        base = janela[0]
        _prev_contadores[suf] = (agora, entrada, saida)
    dt = agora - base[0]
    if dt <= 0:
        return None, None
    return ((entrada - base[1]) / dt,
            (saida - base[2]) / dt)


def _garantir_tabela_nft(forcar=False):
    """Create the counter table if missing; recreate it if the
    discovered addresses changed since it was created (stale counter
    set). In-memory history is preserved; accumulated totals restart
    from zero after a recreate, which the sampler already tolerates.
    Counters only, no verdict: blocks and changes nothing."""
    agora = time.time()
    if (not forcar and _ultima_garantia_nft["ok"]
            and agora - _ultima_garantia_nft["ts"] < 60):
        return True
    expected = {f"{key}_{direction}" for key in DNS_KEYS
                for direction in ("in", "out")}
    try:
        r = subprocess.run(["nft", "-j", "list", "counters", "table",
                            "inet", NFT_TABLE_NAME],
                           capture_output=True, text=True, timeout=8)
        if r.returncode == 0:
            names = {item["counter"]["name"]
                     for item in json.loads(r.stdout).get("nftables", [])
                     if item.get("counter")}
            if names == expected:
                _ultima_garantia_nft.update(ts=agora, ok=True)
                return True
            subprocess.run(["nft", "delete", "table", "inet",
                            NFT_TABLE_NAME],
                           capture_output=True, timeout=8)
            with _lock:
                _prev_contadores.clear()
                _janela_contadores.clear()
        r = subprocess.run(["nft", "-f", "-"], input=NFT_TABELA,
                           capture_output=True, text=True, timeout=8)
        _ultima_garantia_nft.update(ts=agora,
                                    ok=r.returncode == 0)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False


def _read_millidegrees(path):
    """sysfs reports millidegrees (47000 = 47.0 °C)."""
    try:
        with open(path) as f:
            value = float(f.read().strip())
    except (OSError, ValueError):
        return None
    degrees = value / 1000.0
    return degrees if -20 <= degrees <= 150 else None


def _fmt_temp(v):
    return "—" if v is None else f"{v:.1f} °C"


def _server_temperature(hwmon="/sys/class/hwmon",
                        thermal="/sys/class/thermal"):
    """Optional CPU temperature straight from Linux sysfs (no
    lm-sensors dependency). Preference: coretemp package,
    then thermal x86_pkg_temp, then hottest coretemp core,
    then acpitz. Returns None when no sensor is readable, so
    the UI can hide/show a dash instead of inventing data."""
    package = cores = None
    acpitz = []
    try:
        sensors = sorted(os.listdir(hwmon))
    except OSError:
        sensors = []
    for name in sensors:
        base = os.path.join(hwmon, name)
        try:
            with open(os.path.join(base, "name")) as f:
                chip = f.read().strip()
        except OSError:
            continue
        try:
            files = sorted(os.listdir(base))
        except OSError:
            continue
        for filename in files:
            if not (filename.startswith("temp") and
                    filename.endswith("_input")):
                continue
            label = ""
            try:
                with open(os.path.join(
                        base, filename[:-6] + "_label")) as f:
                    label = f.read().strip()
            except OSError:
                pass
            degrees = _read_millidegrees(
                os.path.join(base, filename))
            if degrees is None:
                continue
            if chip == "coretemp":
                if label.lower().startswith("package"):
                    package = degrees
                elif label.lower().startswith("core"):
                    cores = (cores or []) + [degrees]
            elif chip == "acpitz":
                acpitz.append(degrees)
    if package is not None:
        return {"current": round(package, 1),
                "cores": [round(c, 1) for c in (cores or [])],
                "source": "coretemp"}
    try:
        zones = sorted(os.listdir(thermal))
    except OSError:
        zones = []
    for zone in zones:
        base = os.path.join(thermal, zone)
        try:
            with open(os.path.join(base, "type")) as f:
                zone_type = f.read().strip()
        except OSError:
            continue
        if zone_type == "x86_pkg_temp":
            degrees = _read_millidegrees(
                os.path.join(base, "temp"))
            if degrees is not None:
                return {"current": round(degrees, 1),
                        "cores": [round(c, 1)
                                  for c in (cores or [])],
                        "source": "x86_pkg_temp"}
    if cores:
        return {"current": round(max(cores), 1),
                "cores": [round(c, 1) for c in cores],
                "source": "coretemp-core"}
    if acpitz:
        return {"current": round(max(acpitz), 1), "cores": [],
                "source": "acpitz"}
    return None


def _contadores_nft():
    """Return {key: (in_bytes, out_bytes)} per discovered address."""
    try:
        r = subprocess.run(["nft", "-j", "list", "counters", "table",
                            "inet", NFT_TABLE_NAME],
                           capture_output=True, text=True, timeout=8)
        if r.returncode != 0:
            return {}
        bruto = {}
        for item in json.loads(r.stdout).get("nftables", []):
            c = item.get("counter")
            if c and "name" in c:
                bruto[c["name"]] = c.get("bytes", 0)
        return {key: (bruto.get(f"{key}_in"), bruto.get(f"{key}_out"))
                for key in DNS_KEYS}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {}


def _empurrar(chave, valor):
    if valor is None:
        return
    with _lock:
        _hist[chave] = (_hist[chave] + [round(valor, 3)])[-HIST_MAX:]


def _amostrar():
    """Uma amostra de 1 s: cgroup do container + CPU/RAM do
    servidor + banda
    por IP (contadores nft). Atualiza históricos e o estado que
    o /__reference-metrics devolve."""
    agora = time.time()
    cpu_srv = _host_cpu_pct()
    _empurrar("cpu_srv", cpu_srv)
    dados = {"cpu": "—", "cpu_srv": _fmt_pct(cpu_srv), "ram": "—",
             "ram_srv": _host_ram(), "dns": {},
             "temperature": {"current": None, "current_fmt": "—",
                             "min": None, "max": None,
                             "min_fmt": "—", "max_fmt": "—",
                             "cores": [], "source": None,
                             "hist": []}}
    dados["temperature"] = temperature_now()
    lido = _ler_container(agora)
    if lido is not None:
        cpu, ram_bytes, ram_fmt = lido
        if cpu is not None:
            dados["cpu"] = _fmt_pct(cpu)
            _empurrar("cpu", cpu)
        dados["ram"] = ram_fmt
        _empurrar("ram", ram_bytes / 1048576 if ram_bytes else None)
    _garantir_tabela_nft()
    contadores = _contadores_nft()
    if not contadores:
        # Tabela sumiu (reboot): força recriar e relê uma vez.
        _garantir_tabela_nft(forcar=True)
        contadores = _contadores_nft()
    for suf, ip in zip(DNS_KEYS, DNS_IPS):
        entrada, saida = contadores.get(suf, (None, None))
        rate_down, rate_up = _taxa_dns_movel(
            suf, agora, entrada, saida)
        _empurrar(f"{suf}_down", rate_down)
        _empurrar(f"{suf}_up", rate_up)
        with _lock:
            hist_down = list(_hist[f"{suf}_down"])
            hist_up = list(_hist[f"{suf}_up"])
        dados["dns"][suf] = {
            "ip": ip,
            "rate_down": round(rate_down) if rate_down is not None else None,
            "rate_up": round(rate_up) if rate_up is not None else None,
            "rate_down_fmt": (_fmt_bytes(rate_down) + "/s"
                              if rate_down is not None else "—"),
            "rate_up_fmt": (_fmt_bytes(rate_up) + "/s"
                            if rate_up is not None else "—"),
            "total_down": entrada, "total_up": saida,
            "total_down_fmt": _fmt_bytes(entrada),
            "total_up_fmt": _fmt_bytes(saida),
            "hist_down": hist_down, "hist_up": hist_up,
        }
    with _lock:
        dados["hist_cpu"] = list(_hist["cpu"])
        dados["hist_cpu_srv"] = list(_hist["cpu_srv"])
        dados["hist_ram"] = list(_hist["ram"])   # MiB do AdGuard
        _estado.update(ts=agora, data=dados)
    _salvar_historico()  # restart does not zero the charts
    return dados


def metrics():
    with _lock:
        if _estado["data"] is not None:
            return _estado["data"]
    return _amostrar()


# ---- Alteração de card (v11-v15): tamanhos por card, persistidos
# no servidor para valer em qualquer aparelho/navegador.
TAMANHOS_FILE = os.environ.get(
    "AGH_CARD_SIZES_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "card-sizes.json"))
CARDS_TAM_IDS = ({"processador", "memoria", "consultas", "anuncios",
                  "ameacas", "adultos"} | set(DNS_KEYS))
ALT_MIN, ALT_MAX = 70, 300
LAR_MIN, LAR_MAX = 120, 600


def ler_tamanhos():
    try:
        with open(TAMANHOS_FILE, encoding="utf-8") as f:
            dados = json.load(f)
        return validar_tamanhos(dados)
    except (OSError, ValueError):
        return {}


def validar_tamanhos(dados):
    if not isinstance(dados, dict):
        raise ValueError("formato inválido")
    limpo = {}
    for card_id, tam in dados.items():
        if card_id not in CARDS_TAM_IDS or not isinstance(tam, dict):
            raise ValueError(f"card inválido: {card_id}")
        entrada = {}
        for campo, minimo, maximo in (("largura", LAR_MIN, LAR_MAX),
                                      ("altura", ALT_MIN, ALT_MAX)):
            if campo in tam and tam[campo] is not None:
                valor = tam[campo]
                if isinstance(valor, bool) or not isinstance(valor, int):
                    raise ValueError(f"{campo} inválida em {card_id}")
                if not minimo <= valor <= maximo:
                    raise ValueError(
                        f"{campo} de {card_id} fora do limite "
                        f"({minimo} a {maximo} px)")
                entrada[campo] = valor
        if entrada:
            limpo[card_id] = entrada
    return limpo


def salvar_tamanhos(tamanhos):
    tmp = TAMANHOS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(tamanhos, f, ensure_ascii=False, indent=1)
        f.write("\n")
    os.replace(tmp, TAMANHOS_FILE)


def session_ok(cookie):
    """Valida a sessão no próprio AdGuard; cache curto por hash do cookie."""
    if not cookie:
        return False
    key = hashlib.sha256(cookie.encode()).hexdigest()
    now = time.time()
    hit = _auth_cache.get(key)
    if hit and now - hit[0] < 30:
        return hit[1]
    ok = False
    try:
        conn = http.client.HTTPConnection(UPSTREAM[0], UPSTREAM[1], timeout=5)
        conn.request("GET", "/control/status", headers={"Cookie": cookie})
        resp = conn.getresponse()
        resp.read()
        ok = resp.status == 200
        conn.close()
    except OSError:
        ok = False
    _auth_cache[key] = (now, ok)
    return ok


def inject(html_bytes):
    html = html_bytes.decode("utf-8", errors="ignore")
    if "agh-reference-cards-v" in html:
        return html_bytes
    if "</body>" in html:
        html = html.replace("</body>", SCRIPT + "</body>", 1)
    else:
        html += SCRIPT
    return html.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AdGuardReferenceProxy/1.0"

    def log_message(self, fmt, *args):  # sem log de acesso (privacidade)
        pass

    def _send(self, status, body, headers):
        self.send_response(status)
        for k, v in headers:
            if k.lower() not in HOP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _metrics(self):
        if not session_ok(self.headers.get("Cookie", "")):
            self._send(401, b'{"erro":"sem sessao"}',
                       [("Content-Type", "application/json")])
            return
        body = json.dumps(metrics(), ensure_ascii=False).encode()
        self._send(200, body, [("Content-Type", "application/json; charset=utf-8"),
                               ("Cache-Control", "no-store")])

    def _temperature(self):
        if not session_ok(self.headers.get("Cookie", "")):
            self._send(401, b'{"erro":"sem sessao"}',
                       [("Content-Type", "application/json")])
            return
        body = json.dumps({"temperature": temperature_now()},
                          ensure_ascii=False).encode()
        self._send(200, body,
                   [("Content-Type",
                     "application/json; charset=utf-8"),
                    ("Cache-Control", "no-store")])

    def _tamanhos(self):
        if not session_ok(self.headers.get("Cookie", "")):
            self._send(401, b'{"erro":"sem sessao"}',
                       [("Content-Type", "application/json")])
            return
        if self.command == "POST":
            try:
                length = int(self.headers.get("Content-Length") or 0)
                corpo = json.loads(self.rfile.read(length) or b"{}")
                if corpo.get("reset"):
                    tamanhos = {}
                else:
                    tamanhos = validar_tamanhos(corpo.get("tamanhos") or {})
                salvar_tamanhos(tamanhos)
            except (ValueError, OSError) as exc:
                body = json.dumps({"erro": str(exc)},
                                  ensure_ascii=False).encode()
                self._send(400, body,
                           [("Content-Type",
                             "application/json; charset=utf-8")])
                return
        else:
            tamanhos = ler_tamanhos()
        body = json.dumps({"tamanhos": tamanhos},
                          ensure_ascii=False).encode()
        self._send(200, body,
                   [("Content-Type", "application/json; charset=utf-8"),
                    ("Cache-Control", "no-store")])

    def _proxy(self):
        path = self.path.split("?")[0]
        if path == "/__reference-metrics":
            self._metrics()
            return
        if path == "/__reference-temperature":
            self._temperature()
            return
        if path == "/__card-sizes":
            self._tamanhos()
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        # Páginas (HTML/SPA): sem pedido condicional, para o navegador
        # nunca reusar HTML antigo sem o script dos medidores.
        pagina = (path == "/" or path.endswith(".html")
                  or "." not in path.rsplit("/", 1)[-1])
        headers = {}
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in HOP or lk == "accept-encoding":
                continue
            if pagina and lk in ("if-none-match", "if-modified-since"):
                continue
            headers[k] = v
        headers["Host"] = f"{UPSTREAM[0]}:{UPSTREAM[1]}"
        headers["Accept-Encoding"] = "identity"
        xff = self.headers.get("X-Forwarded-For")
        headers["X-Forwarded-For"] = (xff + ", " if xff else "") + self.client_address[0]
        try:
            conn = http.client.HTTPConnection(UPSTREAM[0], UPSTREAM[1], timeout=30)
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = resp.getheaders()
            status = resp.status
            conn.close()
        except OSError:
            self._send(502, "Painel do AdGuard indisponível no momento.".encode(),
                       [("Content-Type", "text/plain; charset=utf-8")])
            return
        ctype = dict((k.lower(), v) for k, v in resp_headers).get("content-type", "")
        if (status == 200 and "text/html" in ctype
                and path not in SEM_INJECAO):
            enc = dict((k.lower(), v) for k, v in resp_headers).get("content-encoding", "")
            if enc == "gzip":
                try:
                    data = gzip.decompress(data)
                except OSError:
                    pass
            data = inject(data)
            resp_headers = [(k, v) for k, v in resp_headers
                            if k.lower() not in ("content-encoding", "etag",
                                                 "last-modified",
                                                 "cache-control")]
            resp_headers.append(("Cache-Control", "no-store"))
        self._send(status, data, resp_headers)

    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_DELETE = _proxy
    do_PATCH = _proxy
    do_HEAD = _proxy
    do_OPTIONS = _proxy


def _temperature_sampler():
    while True:
        try:
            _sample_temperature()
        except Exception:
            pass
        time.sleep(TEMP_S)


def _amostrador():
    """Amostra em segundo plano mesmo sem ninguém no painel,
    para os gráficos já aparecerem desenhados ao abrir."""
    while True:
        try:
            _amostrar()
        except Exception:
            pass
        time.sleep(AMOSTRA_S)


if __name__ == "__main__":
    threading.Thread(target=_amostrador, daemon=True).start()
    threading.Thread(target=_temperature_sampler,
                     daemon=True).start()
    ThreadingHTTPServer(LISTEN, Handler).serve_forever()
