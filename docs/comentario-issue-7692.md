<!-- Comentário pronto para a issue #7692. Anexar print-adguard-limpo.png ao postar. -->

Hi @DisturbedEagle, and hello AdGuard team,

I built a working prototype of exactly what this issue asks for — CPU,
memory and temperature on the dashboard — and I would like to share it
here to support the request, plus show the team a detailed technical
report on where each part could fit in the official codebase.

**What is running today on my home server** (screenshot attached, local
IPs hidden), refreshing every second next to the native cards:

- **Processor** — AdGuard and host CPU usage, with an orange
  **temperature** line, a large temperature value in the legend, core
  range and session min/max.
- **Memory** — AdGuard and host RAM usage.
- **DNS 1 / DNS 2** — incoming/outgoing traffic per detected DNS
  address, with totals. This part goes beyond this issue, so I will
  file it separately and cross-reference it here.
- **Settings → Card size** — width/height of each dashboard card.

It is an unofficial add-on pack (a small proxy in front of the real
panel), not a fork: login, filter lists and DNS settings are untouched,
metrics require a valid session and expose aggregate numbers only —
never queried domains. Measured overhead is about 0.40% of one core.

Repository with the pack, install/uninstall commands and the full
technical report for the team (what was changed, and where each piece
could be added natively — authenticated metrics endpoint, `LocalAddr`
in dnsproxy, cgroup/sysfs collectors, frontend cards, preferences,
i18n and tests):

https://github.com/CavaloBranco3/adguard-home-monitores-pack

Install on an existing official AdGuard Home (Linux, Docker or native):

```bash
curl -fsSLO https://raw.githubusercontent.com/CavaloBranco3/adguard-home-monitores-pack/main/install-monitores-adguard.sh
sudo bash install-monitores-adguard.sh
```

Uninstall (restores the original panel, deletes no data):

```bash
sudo /opt/adguard-monitores/uninstall.sh
```

Credit: idea, requirements and real-world testing by CavaloBranco3,
together with Muse (AI assistant), which helped write the code. Not
affiliated with AdGuard. Happy to help test a native implementation.
