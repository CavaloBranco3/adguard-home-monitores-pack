# Relatório: onde inserir o código no AdGuard Home

**Estado:** relatório preparado, **nada enviado ao GitHub**.  
**Base conferida:** clone local do repositório oficial `AdguardTeam/AdGuardHome`, commit `ad5429a` (“AGDNS-3863 Gopacket-dhcp-vol.41”).  
**Aviso importante:** número de linha muda a cada versão. O que vale de verdade é a **âncora** (nome da função, struct ou rota). As linhas abaixo são as desse commit, conferidas no clone.

---

## Resumo simples para o SAVIO (português)

A modificação que fizemos aqui é uma camada por fora do painel. Para virar recurso oficial, a equipe precisa colocar cada pedaço no lugar certo do código deles. O mapa é este:

| Pedaço | Onde entra no código deles | Arquivo principal |
|---|---|---|
| Contar entrada/saída de cada DNS | No servidor DNS, no momento em que cada consulta é processada | `internal/dnsforward/stats.go` e `middleware.go` |
| Saber em qual IP a consulta chegou | Precisa de um campo novo na biblioteca `dnsproxy` (hoje ela só informa o IP do cliente, não o IP de destino) | biblioteca externa `AdguardTeam/dnsproxy`, struct `DNSContext` |
| Processador e memória | Arquivo novo de coleta, lendo do próprio servidor | novo: `internal/sysmetrics/` (sugerido) |
| Entregar os dados pro painel | Rota nova autenticada, no mesmo padrão das outras | `GET /control/system/metrics` |
| Guardar tamanho dos cards | Junto das preferências que já existem (tema e idioma) | `internal/home/config.go` + `profilehttp.go` |
| Cards na tela inicial | Componente novo ao lado dos cards atuais | `client_v2/src/components/Dashboard/` |
| Tela “Alteração de card” | Item novo no menu Configurações, depois do DHCP | `client_v2/src/common/ui/Menu/Menu.tsx` |
| Textos/traduções | Arquivo de idioma inglês (os outros vêm via Crowdin) | `client_v2/src/__locales/en.json` |
| Documentação da API | Arquivo OpenAPI, que gera o cliente do frontend | `openapi/openapi.yaml` |

Resumo da ópera: **não é um arquivo só**. São uns 8 pontos de inserção, a maioria pequena, mais 2–3 arquivos novos. O único ponto que exige mexer fora do AdGuard Home é a biblioteca `dnsproxy`, para ela informar em qual IP local a consulta chegou — sem isso, não dá para separar DNS 1 de DNS 2 dentro do processo (foi por isso que aqui usamos contadores de rede do Linux).

A parte técnica completa, em inglês para os mantenedores, está abaixo.

---
---

# Technical report for maintainers (English)

## Scope and basis

This report maps a locally validated prototype (dashboard CPU/memory/temperature cards updating every second,
per-DNS-address incoming/outgoing traffic cards, white/full-colour
numbers, and adjustable dashboard card sizes (prototype v41)) onto the current AdGuard Home codebase, so maintainers can see
exactly where each part would live natively.

- Repository examined: `AdguardTeam/AdGuardHome` at commit `ad5429a`.
- Line numbers refer to that commit. **Anchors** (function, struct, route
  names) are the stable reference; lines will drift.
- The prototype itself (reverse-proxy injection, Linux `/proc` + nftables)
  is **not** proposed for copying into core. Only the data model, UX, and
  privacy boundaries are meant to be ported.
- Related existing request: CPU/memory dashboard metrics are already tracked
  in issue #7692. This report additionally covers per-address DNS traffic
  and card sizing, for which no existing request was found.

## Data flow (proposed native design)

```text
DNS client
   |  query to <listen-address>:53 (UDP/TCP/DoT/DoH/DoQ/DNSCrypt)
   v
dnsproxy (library)  -- DNSContext{Req, Res, Addr=client, LocalAddr=NEW}
   |
   v
internal/dnsforward  -- middleware/handler counts bytes per LocalAddr
   |                    (atomic counters, no per-query allocation)
   v
internal/sysmetrics (NEW) -- CPU/memory sampler + traffic counter registry
   |
   |  GET /control/system/metrics   (authenticated, same as /control/stats)
   v
client_v2 dashboard -- new cards next to StatCards, polled every 1 s
   (only while dashboard mounted; measured prototype cost ~0.40% of one core)
client_v2 settings  -- card-size page, persisted via profile/config API
```

Only aggregated numbers leave the backend: no queried domains, no client
addresses, no query log data.

## 1. Backend: HTTP API routes and authentication

Existing pattern: every module registers routes through
`aghhttp.Registrar` (`internal/aghhttp/registrar.go:11`, interface
`Registrar`; `DefaultRegistrar.Register` at line 46). Registration
automatically applies post-install check, gzip, and method enforcement
(`internal/home/control.go:224-245`, `webMw.set`/`webMw.wrap`/`web.ensure`).
Authentication is global middleware; public paths are an explicit allowlist
(`internal/home/authhttp.go:294`, `isPublicResource`). **A new
`/control/...` route is authenticated by default** as long as it is not
added to that allowlist.

Anchors:

| What | File | Line (ad5429a) | Anchor |
|---|---|---|---|
| Route registrar interface | `internal/aghhttp/registrar.go` | 11 | `Registrar.Register(method, path, h)` |
| Stats routes (model to follow) | `internal/stats/http.go` | 234–239 | `(*StatsCtx).initWeb` registers `GET /control/stats`, `POST /control/stats_reset`, `GET /control/stats/config`, `PUT /control/stats/config/update` |
| Stats handler + response struct | `internal/stats/http.go` | 33, 59 | `StatsResp`, `(*StatsCtx).handleStats` |
| Core control routes | `internal/home/control.go` | 179–208 | `(*webAPI).registerControlHandlers` (`/control/status`, `/control/profile`, `/control/profile/update`, …) |
| Public-path allowlist (do not add metrics here) | `internal/home/authhttp.go` | 294 | `isPublicResource` |
| No-cache headers for `/control/*` | `internal/home/middlewares.go` | 64 | `noCacheHeaders` (already covers new route) |

**Insertion:** new file `internal/sysmetrics/http.go` with
`initWeb()` registering the routes below, wired where other modules are
constructed (see §7). Alternatively, if maintainers prefer, the handler can
live in `internal/stats/` next to `handleStats`.

### Proposed endpoints (following existing naming)

Existing names use `/control/<module>` and `/control/<module>/config/update`
(e.g. `/control/stats`, `/control/stats/config/update`,
`/control/profile/update`). Coherent proposal:

- `GET /control/system/metrics` — current CPU, memory, and per-address
  traffic counters/rates, plus short in-memory history for charts.
- Card sizes: extend the existing profile API instead of a new module
  (see §5): `GET /control/profile` / `PUT /control/profile/update`
  (`internal/home/profilehttp.go:20` and `:58`).

Example response (fictional addresses):

```json
{
  "cpu": {
    "process_percent": 0.4,
    "host_percent": 2.1,
    "history": [0.3, 0.5, 0.4]
  },
  "memory": {
    "process_bytes": 268435456,
    "host_used_bytes": 3300000000,
    "host_total_bytes": 8200000000,
    "history": [260000000, 265000000, 268435456]
  },
  "dns_traffic": [
    {
      "address": "192.168.1.250",
      "port": 53,
      "incoming_bytes_total": 123456,
      "outgoing_bytes_total": 234567,
      "incoming_bytes_per_second": 120,
      "outgoing_bytes_per_second": 240,
      "history_incoming": [100, 130, 120],
      "history_outgoing": [210, 260, 240]
    },
    {
      "address": "192.168.1.251",
      "port": 53,
      "incoming_bytes_total": 65432,
      "outgoing_bytes_total": 87654,
      "incoming_bytes_per_second": 60,
      "outgoing_bytes_per_second": 110,
      "history_incoming": [50, 70, 60],
      "history_outgoing": [90, 120, 110]
    }
  ]
}
```

Notes:

- `host_*` fields optional/omitted when unavailable on the platform.
- History is a short ring buffer sampled server-side every 1 s,
  last 360 points (~6 min), persisted across restarts in the prototype
  (disk write throttled to every 5 s), so charts are already drawn when the dashboard opens.
  Client-side accumulation from polling is an acceptable simpler variant.
- Rates computed server-side from counter deltas avoid clock issues in the
  browser.

## 2. Backend: counting traffic per DNS listen address

Where queries are processed today:

| What | File | Line | Anchor |
|---|---|---|---|
| Request handler entry | `internal/dnsforward/requesthandler.go` | 18 | `(*Server).ServeDNS(ctx, p, pctx)` |
| Middleware chain | `internal/dnsforward/middleware.go` | 24 | `(*Server).Wrap(h)`; chain assembled in `internal/dnsforward/config.go:320` `newProxyConfig` (`RequestHandler: ratelimitMw.Wrap(logMw.Wrap(s.Wrap(s)))`) |
| Stats/querylog hook | `internal/dnsforward/stats.go` | 19, 143 | `processQueryLogsAndStats`, `updateStats` (builds `stats.Entry`, calls `s.stats.Update(e)` at line 180) |
| Listen addresses (plain DNS) | `internal/dnsforward/config.go` | 244–248 | `ServerConfig.UDPListenAddrs`, `TCPListenAddrs` |
| Listen addresses (encrypted) | `internal/dnsforward/config.go` | 197–234 | `TLSConfig.TLSListenAddrs/QUICListenAddrs/HTTPSListenAddrs`, `DNSCryptConfig.UDP/TCPListenAddrs` |
| Configured bind hosts | `internal/configmgr/dns.go` | 32–33 | `DNSConfig.BindHosts []netip.Addr` (`yaml:"bind_hosts"`) |

**Key gap:** `proxy.DNSContext` (library `github.com/AdguardTeam/dnsproxy`,
v0.87.1 in `go.mod`) exposes the **client** address (`pctx.Addr`) and, for
connection-oriented protocols, `pctx.Conn` — but no local/destination
address of the listener that received the query. For UDP there is no
connection to ask. Per-address counting therefore needs one small library
change:

- **dnsproxy:** add `LocalAddr netip.AddrPort` to `proxy.DNSContext`,
  populated from the receiving listener (and from packet-info/control
  message when listening on the unspecified address, so `0.0.0.0` binds
  still attribute traffic to the concrete destination IP).
- **AdGuard Home:** count in a thin middleware or in
  `processQueryLogsAndStats`/`updateStats`
  (`internal/dnsforward/stats.go:19/143`): incoming += wire size of
  `pctx.Req`, outgoing += wire size of `pctx.Res`, keyed by
  `pctx.LocalAddr`. Wire size via `dns.Msg.Len()` (miekg/dns) or the packed
  length if available; exact IP/UDP header accounting is not required for a
  dashboard card, but should be documented as DNS-message bytes.
- Counters: `sync/atomic` per address in the new `sysmetrics` registry;
  addresses seeded from `BindHosts`/listen addrs so cards exist (at zero)
  before the first query. Unspecified binds expand to the concrete local
  addresses actually receiving traffic.
- Scope decision for maintainers: plain DNS only, or all protocols
  (DoT/DoH/DoQ/DNSCrypt) grouped by local address. The prototype counts
  plain DNS port 53 only.

This replaces the prototype's Linux nftables counters with in-process
counting: cross-platform, no root/firewall interaction, and it survives
container/NAT setups where host counters would be misleading.

## 3. Backend: CPU, memory and temperature collection

No existing host-metrics collector was found in the tree (no `gopsutil`
dependency; `runtime` is used for version/profile purposes, e.g.
`internal/home/web.go:582`). Suggested new package:

- **New:** `internal/sysmetrics/sysmetrics.go` — sampler + registry +
  history ring buffers; `internal/sysmetrics/http.go` — handlers (§1);
  platform files as needed (`sysmetrics_linux.go`, `_windows.go`,
  `_darwin.go`, `_other.go`) following the existing pattern in
  `internal/aghos/` (`os_linux.go`, `os_windows.go`, `os_unix.go`, …).
- Process memory: `runtime.ReadMemStats` (portable, no dependency) —
  note it reports Go heap, not RSS; document the semantics or read RSS
  per-platform.
- Process CPU: per-platform process times (e.g. `/proc/self/stat` on
  Linux, `GetProcessTimes` on Windows) or a small dependency if
  maintainers prefer; sampling delta over the poll interval.
- Host CPU/memory: per-platform (`/proc/stat` + `/proc/meminfo` on Linux,
  equivalents elsewhere); omit fields where unavailable instead of
  failing the whole endpoint.
- Temperature (optional, same sampler/endpoint): on Linux read sysfs
  directly, no extra dependency — prefer hwmon `coretemp` package
  temperature, then thermal zone `x86_pkg_temp`, then the hottest
  coretemp core, then `acpitz`; include core readings and session
  min/max plus short history. Other platforms expose it only where a
  reliable sensor API exists; absent sensor = omitted field/capability
  flag, never an invented value. Prototype colour bands (conservative
  desktop CPU, no alarmism): green < 70 °C, amber 70–84 °C,
  red ≥ 85 °C.
- Sampling only while needed (on request with short cache, or a light
  ticker while the feature is enabled) to keep idle cost near zero —
  important for Raspberry Pi-class installs.

## 4. Backend: configuration and persistence

| What | File | Line | Anchor |
|---|---|---|---|
| On-disk config struct (actual) | `internal/home/config.go` | 55–137 | `configuration` struct; UI prefs precedent: `Language` (77), `Theme` (80) |
| Config structs package | `internal/configmgr/config.go` | 13–101 | `Config`; `Language` (52), `Theme` (55); DNS block in `internal/configmgr/dns.go` |
| Profile API (read/write UI prefs) | `internal/home/profilehttp.go` | 20, 58 | `handleGetProfile`, `handlePutProfile` |
| Schema versioning | `internal/configmigrate/configmigrate.go` | 5 | `LastSchemaVersion = 35`; migrations in `internal/configmigrate/v*.go`, list in `migrator.go:119` |
| Module wiring at startup | `internal/home/dns.go` | 78–96, 250 | `stats.New(statsConf)`; `dnsforward.NewServer(params)` in `initDNSServer` |

**Insertion for card sizes:** add a `dashboard` (or `ui`) block next to
`Theme`/`Language`, e.g. `card_sizes: {queries: {width: 258, height: 117},
...}` in both `configuration` and `configmgr.Config`, expose it through the
existing profile endpoints, validate ranges server-side (prototype used
width 120–600 px, height 70–300 px), and add a schema migration
(`v36.go`, bump `LastSchemaVersion`) if maintainers require one for a new
optional field. Feature on/off toggles for the new cards can live in the
same block.

## 5. OpenAPI

| What | File | Line | Anchor |
|---|---|---|---|
| Tags list | `openapi/openapi.yaml` | 43–44 | `stats` tag (add `system` tag or reuse `stats`) |
| Stats path (model) | `openapi/openapi.yaml` | 292–317 | `'/stats': get: operationId: stats` (paths are relative to `/control`) |
| Schemas | `openapi/openapi.yaml` | components section | `Stats` schema referenced at line 315 |

**Insertion:** add `'/system/metrics': get:` after `'/stats'` (~line 317)
plus a `SystemMetrics` schema under `components/schemas`, and extend the
profile schemas with card sizes. The frontend client is generated from
this file (`client_v2/orval.config.ts`: input `../openapi/openapi.yaml`,
output `src/api/generated.ts` + `src/api/model/`, baseUrl `control`;
script `api:generate` in `client_v2/package.json:27`) — generated files
should not be hand-edited.

## 6. Frontend (client_v2, SolidJS)

| What | File | Line | Anchor |
|---|---|---|---|
| Dashboard page | `client_v2/src/components/Dashboard/Dashboard.tsx` | 168 | `<StatCards ... />` render; data loaded in `onMount` (line 97) and refresh handler (line 116) |
| Native stat cards row | `client_v2/src/components/Dashboard/blocks/StatCards/StatCards.tsx` | 47 | `StatCards` component (4 cards: queries, blocked, threats, adult) |
| Single card component | `client_v2/src/components/Dashboard/blocks/StatCard/StatCard.tsx` | — | `StatCard` (reuse for new cards to match style/charts) |
| Stats store / API call | `client_v2/src/stores/stats.ts` | 94, 139 | `getStats`, `getStatsConfig` (generated client `stats()` from `src/api/generated.ts`) |
| Menu (Settings submenu) | `client_v2/src/common/ui/Menu/Menu.tsx` | 65–87 | Settings `AccordionSection` items: General, DNS, Protocols, Clients, DHCP (line 85) |
| Routes | `client_v2/src/components/Routes/Paths.ts` | 6–36, 45–80 | `RoutePath` / `Paths` maps |
| Route registration | `client_v2/src/components/App/index.tsx` | 202–231 | `<Route path={Paths.Dashboard} ... />` list; Settings at 208, DHCP at 216 |
| Settings page | `client_v2/src/components/Settings/Settings.tsx` | — | existing sections (model for card-size section) |
| Locales | `client_v2/src/__locales/en.json` | — | English source strings; other locales via Crowdin |
| Generated API client | `client_v2/src/api/generated.ts`, `src/api/model/` | — | regenerated via `npm run api:generate`, do not edit |

**Insertions:**

1. **New cards:** `components/Dashboard/blocks/SystemCards/` (CPU, memory,
   per-address traffic) reusing `StatCard`, rendered right after
   `<StatCards>` in `Dashboard.tsx` (line 168), so they form the second
   row of the same grid. Card titles include the listen address
   (`DNS 1 · <address>`) with an incoming/outgoing legend.
   Temperature lives **only in the Processor card** in v41 (legend
   value in orange at the Memory value font size, orange chart line,
   core range + session min/max below). An earlier strip inside
   General Statistics was removed in real-world testing because it made
   that card too large; do not re-add it there.
2. **Store:** `stores/systemMetrics.ts` (new) polling the generated
   `systemMetrics()` client every 1 s while the dashboard is mounted;
   stop on unmount. Keep previous values painted on refetch, like stats.
3. **Card-size page:** new route (e.g. `Paths.CardSizes = '/card_sizes'`
   in `Paths.ts`, `<Route>` in `App/index.tsx` near line 216), menu item
   after DHCP in `Menu.tsx` (after line 85), page component under
   `components/Settings/` with width/height inputs per card, save/reset,
   using the extended profile API. Apply sizes as CSS width/height with
   `max-width: 100%`/`min-width: 0` guards so saved sizes can never
   overflow the grid or cause horizontal scrolling (a real bug class found
   while prototyping).
4. **i18n:** add keys to `__locales/en.json` only; translations follow the
   normal Crowdin flow.

## 7. Wiring and lifecycle

- Construct the metrics registry alongside stats in
  `internal/home/dns.go` (near `stats.New`, line 96), pass the traffic
  counter into `dnsforward` server params (near `dnsforward.NewServer`,
  line 250), and register HTTP handlers with the same `httpReg` used by
  stats/querylog/filtering.
- Counters are in-memory only (reset on restart), like the prototype;
  persisting them is optional and probably unnecessary.
- Feature toggle: if disabled, no sampling ticker and cards hidden;
  counting itself is a few atomic adds per query.

## 8. Tests

| Area | Existing location | Suggested additions |
|---|---|---|
| Stats HTTP | `internal/stats/http_internal_test.go`, `stats_test.go` | handler test for `/control/system/metrics` (auth required, shape, omitted host fields) in `internal/sysmetrics/http_internal_test.go` |
| DNS processing | `internal/dnsforward/stats_internal_test.go`, `middleware_internal_test.go`, `requesthandler_internal_test.go` | per-address counting test with two local addresses; unspecified-bind attribution |
| Config/migration | `internal/home/config_internal_test.go`, `internal/configmigrate/*_test.go` | card-size validation ranges; migration test if schema bumped |
| Frontend | `client_v2/src/__tests__/dashboard-store.test.ts`, `dashboard-*.test.tsx` | store polling test; card rendering with 1/2/N addresses; size application without overflow |
| E2E | `client_v2` Playwright (`test:e2e`) | dashboard shows cards; settings page saves and resets sizes |

## 9. Privacy and security

- Endpoint authenticated like every other `/control/*` route; never added
  to `isPublicResource` (`internal/home/authhttp.go:294`).
- Aggregates only: no domains, no client IPs, no query-log content.
- Listen addresses in the response are the server's own configured
  addresses, already visible to admins in settings/DNS info.
- No new listening ports, no firewall/nftables changes, no root
  requirement — unlike the prototype.
- Card-size input validated server-side with hard min/max.

## 10. Suggested implementation order

1. dnsproxy: `DNSContext.LocalAddr` (+ tests there).
2. Backend: `internal/sysmetrics` counters + sampler + endpoint + OpenAPI.
3. Frontend: regenerate API client, store, cards on dashboard.
4. Card sizes: config/profile fields + settings page + menu/route/i18n.
5. Tests and docs/changelog entries per project conventions
   (`CONTRIBUTING.md`: discuss in an issue before code; English title).

## v41 prototype details validated in real use (what changed, exactly)

- **Processor card:** 1-second chart, three lines (AdGuard CPU, host CPU,
  temperature). Fixed chart height (38 px at the saved 117 px card height)
  and fixed bands (CPU 0–20%, temperature 20–70 °C) so only lines move —
  earlier dynamic scaling made the chart stretch/shrink every second and
  was rejected in testing. Temperature value large, bold, orange
  (`#f08c00`, same as its line), same font size as the Memory value,
  spaced from the word "temperatura". Below: white/full-colour numbers
  for AdGuard/host percentages and `cores min–max · session min · max`.
- **Memory card:** AdGuard usage + host used/total, 1-second chart,
  stable stepped scale with hysteresis (old points never change height).
- **DNS 1 / DNS 2 cards:** one per automatically detected listen address,
  incoming ↓ / outgoing ↑ legend, current rate smoothed over a 5-second
  moving window (exact totals), white/full-colour totals, 1-second chart,
  per-address isolation proven by sending queries to one address only.
- **Card sizes:** Settings → "Alteração de card" after DHCP, width/height
  per card (8 cards), server-persisted, reset to default, validated
  ranges, saved width as a cap (`min(saved, 100%)`, `min-width:0`) so the
  grid never overflows.
- **Scope guards:** monitors only on the dashboard route (an early version
  leaked into Settings → Clients and was fixed with a route guard);
  temperature only in the Processor card; native cards/statistics
  untouched.
- **Lightweight sampling:** container CPU/RAM from cgroup (no
  `docker stats` per second; fallback at most every 15 s), host from
  `/proc`, temperature from sysfs, traffic from nftables counters in the
  prototype. Measured proxy cost ~0.40% of one core at 1-second updates.
- **History:** 360 points / 6 minutes per series, persisted across
  restarts (atomic write every 5 s), stale data discarded after long
  stops; left side padded with the first real reading, never invented
  variation.
- **Privacy:** session required, aggregates only, no domains/clients.
  Screenshot for sharing has local IPs covered; upstream public
  DNS-over-HTTPS (Cloudflare/Google) may be mentioned as context.

### Where each v41 detail lands natively

| v41 detail | Native home |
|---|---|
| 1 s sampler + 360-point history | `internal/sysmetrics` ticker + ring buffers; endpoint returns history |
| Temperature (sysfs, cores, min/max) | `internal/sysmetrics` platform collector; omit when no sensor |
| Per-address traffic + auto-detection | dnsproxy `DNSContext.LocalAddr` + counters keyed by it; seed from `BindHosts` |
| Fixed chart height/scale, white numbers | `client_v2` SystemCards components + CSS; no backend change |
| Card-size page after DHCP | Menu.tsx after DHCP item, new route, profile/config persistence |
| Dashboard-only scope | Render only in Dashboard component; store stops on unmount |
| Authenticated aggregates endpoint | `GET /control/system/metrics`, never in `isPublicResource` |
| OpenAPI + generated client | `openapi/openapi.yaml`, then `npm run api:generate` |
| i18n | `client_v2/src/__locales/en.json` keys only |
| Tests | sysmetrics handler, dnsforward per-address counting, config validation, frontend store/cards, e2e |


## Limitations of this report

- Line numbers are for commit `ad5429a` only; anchors are the reference.
- The dnsproxy change is described from its public API surface as used by
  AdGuard Home (`pctx.Addr`, `pctx.Conn`, `pctx.Req/Res`); exact
  population points inside dnsproxy are for its maintainers to choose.
- CPU/host metrics semantics (process vs container vs host, heap vs RSS)
  need a maintainer decision, especially under Docker.
- Nothing here has been submitted upstream; this is a mapping to attach to
  the feature request after approval.


## Detecção automática dos endereços DNS (atualização)

No protótipo, `dns_discovery.py` encontra os endereços de cada servidor
sem configuração manual, nesta ordem: override `AGH_DNS_IPS` (opcional) →
`dns.bind_hosts`/`dns.port` do `AdGuardHome.yaml` (`ADGUARD_CONFIG` ou
caminhos comuns; `0.0.0.0`/`::` expandem para os IPs das interfaces,
loopback/link-local caem quando há IP de LAN) → sockets escutando na
porta DNS → IPs globais das interfaces. Suporta 1, 2 ou mais endereços
IPv4/IPv6, ordem estável e sem duplicados; títulos `DNS N · <ip>`,
chaves `dnsN`, históricos e contadores nftables (`inet`) são gerados
dos endereços detectados. Se o conjunto mudar, a tabela de contadores é
recriada (histórico em memória preservado, totais zeram) e o proxy deve
ser reiniciado para reler a configuração.

Na implementação nativa isso fica mais simples e robusto: o próprio
AdGuard Home já conhece `DNSConfig.BindHosts`
(`internal/configmgr/dns.go:32–33`) e, com o campo `LocalAddr` proposto
no `proxy.DNSContext` do dnsproxy, sabe em qual endereço cada consulta
chegou — os cards nascem com os IPs certos de cada servidor, sem o
usuário digitar nada e reagindo a reload de configuração.

---

**Credit:** Idea, requirements and real-world testing by CavaloBranco3, together with Muse (AI assistant), which helped write the reference prototype code. This was not created from scratch by one person alone; it is a shared reference built from a real home setup and offered to help the maintainers.
