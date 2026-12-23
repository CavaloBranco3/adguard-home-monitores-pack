# AdGuard Home — "Monitors only" add-on pack

Unofficial add-on that adds monitoring charts to the dashboard of an
**already installed, official**
[AdGuard Home](https://github.com/AdguardTeam/AdGuardHome), without
reinstalling anything and without wiping login, filter lists or DNS
settings.

> Credit: idea, requirements and real-world testing by
> **CavaloBranco3**, together with **Muse (AI assistant)**, which
> helped write the code. Not affiliated with AdGuard. No AdGuard
> binary is redistributed; AdGuard Home is GPL-3.0 and stays yours,
> untouched.

## What you get

On the dashboard, next to the native cards, refreshing **every
second**: **Processor** (AdGuard + host usage, orange temperature
line with a large legend value, cores and min/max), **Memory**,
**DNS 1 / DNS 2** incoming/outgoing traffic per detected DNS
address with totals, and **Settings → Card size** to adjust each
card's width/height. Monitors only show on the dashboard, require a
valid session and expose aggregate numbers only — never queried
domains.

## Install

Requires a working official AdGuard Home (Docker or native) on
Linux with systemd and python3.

```bash
unzip adguard-home-monitores-pack.zip
cd adguard-home-monitores-pack
sudo ./install.sh          # --dry-run shows the plan, --help lists options
```

Or straight from the repository, in the terminal:

```bash
git clone https://github.com/CavaloBranco3/adguard-home-monitores-pack.git
cd adguard-home-monitores-pack
sudo ./install.sh
```


The installer detects your AdGuard, backs up first, and puts a
small proxy in front of the real panel: on Docker the container is
recreated identically (same image, volumes, network and DNS ports)
with the web panel bound to `127.0.0.1:18088` and the original kept
stopped for rollback; natively only `http.address` moves to
loopback. Any failure rolls back automatically. Note: Docker
Compose recreating the service undoes the panel port change — just
re-run the installer. `--proxy-only` never touches your AdGuard but
leaves the original panel reachable.

Temperature needs a Linux sysfs sensor; per-DNS traffic uses
counter-only nftables rules (no blocking).

## Update / remove

```bash
sudo ./install.sh --yes                    # updates monitors only
sudo /opt/adguard-monitores/uninstall.sh   # restores the original
```

Data, login and lists are never deleted. See
[SECURITY.md](SECURITY.md). MIT licensed (see [LICENSE](LICENSE));
AdGuard Home is a separate GPL-3.0 project by AdGuard.


## Screenshot and report for the AdGuard team

![Dashboard with monitors (local IPs hidden)](docs/print-adguard-limpo.png)

Detailed report of what changed and where each part could fit in the
official codebase: [docs/relatorio-equipe-adguard.md](docs/relatorio-equipe-adguard.md)
and [docs/relatorio-github-v41.md](docs/relatorio-github-v41.md).
- **35 languages (v42):** monitor labels follow the language selected in AdGuard Home (same list as v1.0.3) or the browser; unknown languages fall back to English.
