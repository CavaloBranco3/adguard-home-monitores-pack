#!/usr/bin/env python3
"""Plan recreating an existing AdGuard Home container with its web
panel bound to loopback only, so the monitors proxy can sit in front.

Reads `docker inspect` JSON on stdin and prints a JSON plan:
  web_container_port, web_host_bindings, dns_bindings, warnings,
  unsupported (features we refuse to guess), create_args (docker create
  arguments, without the leading "docker create").

Nothing is executed here; install.sh decides and keeps the original
container renamed as backup for rollback/uninstall.
"""
import json
import sys

# Container ports that are never the web panel.
NON_WEB = {53, 67, 68, 853, 784, 8853, 5443, 6060}


def parse_port_key(key):
    port, _, proto = key.partition("/")
    return int(port), (proto or "tcp").lower()


def main():
    container = sys.argv[1]
    upstream_port = int(sys.argv[2])
    forced_web = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] else 0
    data = json.load(sys.stdin)
    if isinstance(data, list):
        data = data[0]
    cfg = data.get("Config") or {}
    host = data.get("HostConfig") or {}
    bindings = host.get("PortBindings") or {}
    warnings, unsupported = [], []

    published = {}
    for key, binds in bindings.items():
        port, proto = parse_port_key(key)
        published.setdefault(port, []).append((proto, binds or []))
    dns_bindings = []
    for port in sorted(published):
        if port == 53:
            for proto, binds in published[port]:
                for b in binds:
                    dns_bindings.append({
                        "proto": proto,
                        "host_ip": b.get("HostIp", ""),
                        "host_port": b.get("HostPort", ""),
                    })

    web_candidates = [p for p in sorted(published)
                      if p not in NON_WEB
                      and any(proto == "tcp" for proto, _ in published[p])]
    if forced_web:
        web_port = forced_web
    elif len(web_candidates) == 1:
        web_port = web_candidates[0]
    elif not web_candidates:
        web_port = 0
    else:
        # Prefer the usual AdGuard Home web ports.
        for pref in (80, 3000, 8080):
            if pref in web_candidates:
                web_port = pref
                break
        else:
            web_port = -1  # ambiguous: caller must ask

    plan = {
        "container": container,
        "image": cfg.get("Image", ""),
        "web_container_port": web_port,
        "web_candidates": web_candidates,
        "dns_bindings": dns_bindings,
        "network_mode": host.get("NetworkMode", ""),
        "warnings": warnings,
        "unsupported": unsupported,
        "create_args": [],
    }
    if web_port <= 0:
        print(json.dumps(plan))
        return

    # Features we will not silently drop on recreate.
    if host.get("Links"):
        unsupported.append("links")
    if host.get("VolumesFrom"):
        unsupported.append("volumes_from")
    for field in ("IpcMode", "PidMode", "UTSMode", "CgroupnsMode"):
        if host.get(field) not in ("", "private", None):
            unsupported.append(field.lower())
    if host.get("Runtime") not in ("", "runc", None):
        unsupported.append("runtime")
    if cfg.get("Healthcheck"):
        warnings.append("healthcheck do container não é copiado")

    args = ["--name", container]
    if host.get("Privileged"):
        args.append("--privileged")
    if cfg.get("Hostname"):
        args += ["--hostname", cfg["Hostname"]]
    if cfg.get("Domainname"):
        args += ["--domainname", cfg["Domainname"]]
    if cfg.get("MacAddress"):
        args += ["--mac-address", cfg["MacAddress"]]
    if cfg.get("User"):
        args += ["--user", cfg["User"]]
    if cfg.get("WorkingDir"):
        args += ["--workdir", cfg["WorkingDir"]]
    for env in cfg.get("Env") or []:
        args += ["--env", env]
    for key, value in (cfg.get("Labels") or {}).items():
        args += ["--label", f"{key}={value}"]

    network = host.get("NetworkMode") or ""
    if network and network != "default":
        args += ["--network", network]
        nets = (data.get("NetworkSettings") or {}).get("Networks") or {}
        for net_name, net in nets.items():
            if net_name == network:
                for alias in net.get("Aliases") or []:
                    if alias != container and len(alias) != 12:
                        args += ["--network-alias", alias]
    restart = (host.get("RestartPolicy") or {})
    if restart.get("Name"):
        policy = restart["Name"]
        if policy == "on-failure" and restart.get("MaximumRetryCount"):
            policy += f":{restart['MaximumRetryCount']}"
        args += ["--restart", policy]

    binds = host.get("Binds") or []
    if binds:
        for bind in binds:
            args += ["--volume", bind]
    else:
        for mount in data.get("Mounts") or []:
            parts = [f"type={mount.get('Type', 'volume')}"]
            if mount.get("Name") or mount.get("Source"):
                parts.append(f"source={mount.get('Name') or mount['Source']}")
            parts.append(f"target={mount['Destination']}")
            if not mount.get("RW", True):
                parts.append("readonly")
            args += ["--mount", ",".join(parts)]

    # Port bindings: identical, except the web panel moves to loopback.
    for key in sorted(bindings):
        port, proto = parse_port_key(key)
        for bind in bindings[key] or []:
            if port == web_port and proto == "tcp":
                continue  # replaced below
            host_ip = bind.get("HostIp", "")
            host_port = bind.get("HostPort", "")
            spec = f"{host_ip}:{host_port}:{port}/{proto}" if host_ip \
                else f"{host_port}:{port}/{proto}"
            args += ["--publish", spec]
    args += ["--publish", f"127.0.0.1:{upstream_port}:{web_port}/tcp"]

    for cap in host.get("CapAdd") or []:
        args += ["--cap-add", cap]
    for cap in host.get("CapDrop") or []:
        args += ["--cap-drop", cap]
    for dev in host.get("Devices") or []:
        spec = dev.get("PathOnHost", "")
        if dev.get("PathInContainer") not in ("", spec):
            spec += ":" + dev["PathInContainer"]
        if dev.get("CgroupPermissions") not in ("", "rwm"):
            spec += ":" + dev["CgroupPermissions"]
        args += ["--device", spec]
    for key, value in (host.get("Sysctls") or {}).items():
        args += ["--sysctl", f"{key}={value}"]
    for extra in host.get("ExtraHosts") or []:
        args += ["--add-host", extra]
    for dns in host.get("Dns") or []:
        args += ["--dns", dns]
    for search in host.get("DnsSearch") or []:
        args += ["--dns-search", search]
    for tmpfs in (host.get("Tmpfs") or {}):
        args += ["--tmpfs", tmpfs]
    if host.get("ReadonlyRootfs"):
        args.append("--read-only")
    if host.get("Init"):
        args.append("--init")
    if host.get("Memory"):
        args += ["--memory", str(host["Memory"])]
    if host.get("MemorySwap"):
        args += ["--memory-swap", str(host["MemorySwap"])]
    if host.get("NanoCpus"):
        args += ["--cpus", str(host["NanoCpus"] / 1e9)]
    if host.get("CpuShares"):
        args += ["--cpu-shares", str(host["CpuShares"])]
    if host.get("PidsLimit") not in (None, 0, -1):
        args += ["--pids-limit", str(host["PidsLimit"])]
    log_cfg = host.get("LogConfig") or {}
    if log_cfg.get("Type") and log_cfg["Type"] != "json-file":
        args += ["--log-driver", log_cfg["Type"]]
        for key, value in (log_cfg.get("Config") or {}).items():
            args += ["--log-opt", f"{key}={value}"]
    if cfg.get("StopSignal"):
        args += ["--stop-signal", cfg["StopSignal"]]
    if cfg.get("StopTimeout"):
        args += ["--stop-timeout", str(cfg["StopTimeout"])]

    entrypoint = cfg.get("Entrypoint") or []
    if entrypoint:
        args += ["--entrypoint", entrypoint[0]]
        if len(entrypoint) > 1:
            warnings.append("entrypoint com argumentos extras não copiado")
    args.append(cfg.get("Image", ""))
    args += list(cfg.get("Cmd") or [])
    plan["create_args"] = args
    print(json.dumps(plan))


if __name__ == "__main__":
    main()
