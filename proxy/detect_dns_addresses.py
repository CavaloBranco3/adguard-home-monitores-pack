#!/usr/bin/env python3
"""Read-only helper: show the DNS addresses auto-discovery finds.

Uses the same discovery order as reference_proxy.py (manual override,
AdGuard Home config dns.bind_hosts, listening sockets, interfaces).
Prints only; changes no network, firewall, service or file.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dns_discovery import discover_dns_addresses  # noqa: E402


def main():
    try:
        found = discover_dns_addresses()
    except ValueError as exc:
        print(f"Discovery failed: {exc}")
        print("Set ADGUARD_CONFIG=<path to AdGuardHome.yaml> or")
        print("AGH_DNS_IPS=<ip>[,<ip>...] and try again.")
        return 1
    print(f"Discovered via: {found.source} (DNS port {found.port})")
    for key, title in zip(found.keys, found.titles):
        print(f"  {key}: {title}")
    print("\nNo manual address configuration is needed; the proxy "
          "discovers these on startup.")
    print("Optional override only: AGH_DNS_IPS="
          + ",".join(found.addresses))
    print("\nNo changes were made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
