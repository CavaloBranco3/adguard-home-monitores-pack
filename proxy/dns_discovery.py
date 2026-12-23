#!/usr/bin/env python3
"""Automatic discovery of AdGuard Home DNS listen addresses.

Discovery order (first source that yields addresses wins):

1. Manual override: ``AGH_DNS_IPS`` environment variable.
2. AdGuard Home configuration file (``ADGUARD_CONFIG`` or
   ``AGH_ADGUARD_CONFIG``, then common install paths): the
   ``dns.bind_hosts`` list and ``dns.port``.
3. Listening UDP/TCP sockets on the DNS port (``ss``).
4. Global addresses assigned to local interfaces (``ip`` command),
   as a documented last resort.

Wildcard bind addresses (``0.0.0.0`` / ``::``) are expanded to the
host's global interface addresses of the same family. Loopback and
link-local addresses are dropped when a routable/LAN address exists.
Order is stable: configuration/manual order is preserved (so DNS 1 /
DNS 2 keep the meaning the administrator gave them); socket/interface
results are sorted deterministically. Duplicates are removed.

This module is read-only: it never changes network, firewall or
service configuration. A native AdGuard Home implementation would not
need most of this: it already knows its own ``dns.bind_hosts`` and the
local address each query arrived on.
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass

DEFAULT_CONFIG_PATHS = (
    "/opt/adguardhome/conf/AdGuardHome.yaml",
    "/opt/adguard-home/conf/AdGuardHome.yaml",
    "/etc/AdGuardHome.yaml",
    "AdGuardHome.yaml",
)


@dataclass(frozen=True)
class Discovery:
    addresses: tuple          # tuple[str, ...], 1..N addresses
    port: int = 53
    source: str = "manual"    # manual|config|sockets|interfaces

    @property
    def keys(self):
        return tuple(f"dns{i}" for i in range(1, len(self.addresses) + 1))

    @property
    def titles(self):
        return tuple(f"DNS {i} · {ip}"
                     for i, ip in enumerate(self.addresses, 1))


def parse_manual(raw):
    """Parse the AGH_DNS_IPS override: one or more IPv4/IPv6 addresses."""
    parts = [p.strip().strip("[]") for p in (raw or "").split(",")
             if p.strip()]
    if not parts:
        raise ValueError("AGH_DNS_IPS is empty")
    addresses = []
    for part in parts:
        addr = ipaddress.ip_address(part)  # raises ValueError if invalid
        if addr.is_unspecified:
            raise ValueError(
                "AGH_DNS_IPS must not contain a wildcard address")
        text = str(addr)
        if text not in addresses:
            addresses.append(text)
    return tuple(addresses)


def _clean(candidates):
    """Validate, deduplicate and filter candidate address strings."""
    parsed = []
    for cand in candidates or ():
        try:
            addr = ipaddress.ip_address(str(cand).strip().strip("[]"))
        except ValueError:
            continue
        if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
            continue
        if addr not in parsed:
            parsed.append(addr)
    # Prefer LAN/routable addresses: drop loopback/link-local when a
    # better address exists, keep them only if they are all we have.
    better = [a for a in parsed if not a.is_loopback
              and not a.is_link_local]
    chosen = better or parsed
    return tuple(str(a) for a in chosen)


def parse_adguard_config(text):
    """Extract (bind_hosts, port) from AdGuardHome.yaml text.

    Deliberately a small, dependency-free reader for the two fields we
    need; it understands inline lists (``bind_hosts: [1.2.3.4, ::1]``)
    and block lists (``- 1.2.3.4``) under the top-level ``dns:`` key.
    """
    bind_hosts, port = [], 53
    in_dns = False
    dns_indent = 0
    collecting = False
    for raw in (text or "").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if not in_dns:
            if re.match(r"^dns\s*:\s*$", line):
                in_dns, dns_indent = True, indent
            continue
        if indent <= dns_indent and not line.startswith("- "):
            break  # next top-level section
        if collecting:
            if line.startswith("- "):
                bind_hosts.append(line[2:].strip().strip("'\""))
                continue
            collecting = False
        match = re.match(r"^bind_hosts\s*:\s*(.*)$", line)
        if match:
            rest = match.group(1).strip()
            if rest.startswith("["):
                inner = rest.strip("[]")
                bind_hosts.extend(
                    p.strip().strip("'\"") for p in inner.split(",")
                    if p.strip())
            elif rest:
                bind_hosts.append(rest.strip("'\""))
            else:
                collecting = True
            continue
        match = re.match(r"^port\s*:\s*(\d+)\s*$", line)
        if match:
            port = int(match.group(1))
    return bind_hosts, port


def _run(command, timeout=8):
    if not shutil.which(command[0]):
        return None
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def interface_addresses():
    """Global IPv4/IPv6 addresses assigned to local interfaces."""
    out = _run(["ip", "-j", "addr", "show", "scope", "global"])
    addresses = []
    if out:
        try:
            for iface in json.loads(out):
                for info in iface.get("addr_info", []):
                    if info.get("local"):
                        addresses.append(info["local"])
        except ValueError:
            pass
    if not addresses:
        out = _run(["hostname", "-I"])
        if out:
            addresses = out.split()
    cleaned = _clean(addresses)
    # Deterministic order for discovered (non-configured) addresses.
    return tuple(sorted(
        cleaned,
        key=lambda s: (ipaddress.ip_address(s).version,
                       int(ipaddress.ip_address(s)))))


def socket_addresses(port=53):
    """Local addresses with a UDP/TCP listener on the DNS port."""
    out = _run(["ss", "-H", "-lntup"])
    if not out:
        return ()
    found = []
    for line in out.splitlines():
        for token in line.split():
            match = re.match(r"^(?:\[([0-9a-fA-F:]+)\]|(\S+)):(\d+)$",
                             token)
            if match and int(match.group(3)) == port:
                found.append(match.group(1) or match.group(2))
                break
    return _expand_wildcards(found)


def _expand_wildcards(candidates):
    """Replace 0.0.0.0/:: with interface addresses of that family."""
    expanded = []
    interfaces = None
    for cand in candidates or ():
        text = str(cand).strip().strip("[]")
        if text in ("0.0.0.0", "::", "*"):
            if interfaces is None:
                interfaces = interface_addresses()
            version = 6 if text == "::" else 4
            expanded.extend(
                ip for ip in interfaces
                if ipaddress.ip_address(ip).version == version)
        else:
            expanded.append(text)
    return _clean(expanded)


def discover_dns_addresses(env=None, config_text=None,
                           socket_candidates=None,
                           interface_candidates=None):
    """Return a Discovery following the documented order.

    The ``*_candidates``/``config_text`` parameters exist for tests;
    production callers pass only ``env`` (default: os.environ).
    """
    env = os.environ if env is None else env
    port_override = env.get("AGH_DNS_PORT", "").strip()

    def finish(addresses, port, source):
        if port_override:
            port = int(port_override)
        if not 1 <= port <= 65535:
            raise ValueError("DNS port must be between 1 and 65535")
        return Discovery(tuple(addresses), port, source)

    manual = env.get("AGH_DNS_IPS", "").strip()
    if manual:
        return finish(parse_manual(manual), 53, "manual")

    if config_text is None:
        paths = [env.get("ADGUARD_CONFIG", "").strip(),
                 env.get("AGH_ADGUARD_CONFIG", "").strip(),
                 *DEFAULT_CONFIG_PATHS]
        for path in paths:
            if path and os.path.isfile(path):
                try:
                    with open(path, encoding="utf-8") as handle:
                        config_text = handle.read()
                    break
                except OSError:
                    continue
    if config_text:
        bind_hosts, port = parse_adguard_config(config_text)
        addresses = _expand_wildcards(bind_hosts)
        if addresses:
            return finish(addresses, port, "config")

    port = int(port_override) if port_override else 53
    if socket_candidates is None:
        addresses = socket_addresses(port)
    else:
        addresses = _expand_wildcards(socket_candidates)
    if addresses:
        return finish(addresses, port, "sockets")

    if interface_candidates is None:
        addresses = interface_addresses()
    else:
        addresses = _clean(interface_candidates)
    if addresses:
        return finish(addresses, port, "interfaces")

    raise ValueError(
        "could not discover DNS listen addresses; set AGH_DNS_IPS or "
        "ADGUARD_CONFIG (path to AdGuardHome.yaml)")
