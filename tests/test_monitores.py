#!/usr/bin/env python3
"""Local tests for automatic DNS discovery + reference prototype.

Fictional addresses only; no production server is contacted and no
nftables rules are created.
"""

import importlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "proxy"))
import dns_discovery as dd  # noqa: E402

CONFIG_TWO = """
http:
  address: 127.0.0.1:18088
dns:
  bind_hosts:
    - 10.20.30.40
    - 10.20.30.41
  port: 53
  upstream_dns:
    - https://dns.example/dns-query
filters:
  - enabled: true
"""


class DiscoveryTests(unittest.TestCase):
    def test_config_bind_hosts_block_list(self):
        found = dd.discover_dns_addresses(env={}, config_text=CONFIG_TWO)
        self.assertEqual(found.source, "config")
        self.assertEqual(found.addresses, ("10.20.30.40", "10.20.30.41"))
        self.assertEqual(found.titles,
                         ("DNS 1 · 10.20.30.40", "DNS 2 · 10.20.30.41"))
        self.assertEqual(found.port, 53)

    def test_config_inline_list_and_custom_port(self):
        text = "dns:\n  bind_hosts: [172.16.9.10, '172.16.9.11']\n" \
               "  port: 5353\n"
        found = dd.discover_dns_addresses(env={}, config_text=text)
        self.assertEqual(found.addresses, ("172.16.9.10", "172.16.9.11"))
        self.assertEqual(found.port, 5353)

    def test_manual_override_wins_over_config(self):
        found = dd.discover_dns_addresses(
            env={"AGH_DNS_IPS": "192.168.99.2"},
            config_text=CONFIG_TWO)
        self.assertEqual(found.source, "manual")
        self.assertEqual(found.addresses, ("192.168.99.2",))

    def test_single_and_three_addresses(self):
        one = dd.discover_dns_addresses(
            env={}, config_text="dns:\n  bind_hosts: [10.0.0.2]\n")
        self.assertEqual(one.keys, ("dns1",))
        three = dd.discover_dns_addresses(
            env={},
            config_text="dns:\n  bind_hosts:\n    - 10.0.0.2\n"
                        "    - 10.0.0.3\n    - 10.0.0.2\n"
                        "    - fd00::2\n")
        self.assertEqual(three.addresses,
                         ("10.0.0.2", "10.0.0.3", "fd00::2"))
        self.assertEqual(three.keys, ("dns1", "dns2", "dns3"))

    def test_wildcard_expands_to_interfaces(self):
        original = dd.interface_addresses
        dd.interface_addresses = lambda: ("10.1.1.5", "fd00::5")
        try:
            found = dd.discover_dns_addresses(
                env={}, config_text="dns:\n  bind_hosts: [0.0.0.0]\n")
            self.assertEqual(found.addresses, ("10.1.1.5",))
            found6 = dd.discover_dns_addresses(
                env={}, config_text="dns:\n  bind_hosts: ['::']\n")
            self.assertEqual(found6.addresses, ("fd00::5",))
        finally:
            dd.interface_addresses = original

    def test_loopback_dropped_when_lan_exists(self):
        found = dd.discover_dns_addresses(
            env={},
            config_text="dns:\n  bind_hosts: [127.0.0.1, 10.0.0.2, ::1]\n")
        self.assertEqual(found.addresses, ("10.0.0.2",))
        only_local = dd.discover_dns_addresses(
            env={}, config_text="dns:\n  bind_hosts: [127.0.0.1]\n")
        self.assertEqual(only_local.addresses, ("127.0.0.1",))

    def test_socket_and_interface_fallbacks(self):
        found = dd.discover_dns_addresses(
            env={}, config_text="dns:\n  bind_hosts: []\n",
            socket_candidates=["10.2.2.2", "10.2.2.3"])
        self.assertEqual((found.source, found.addresses),
                         ("sockets", ("10.2.2.2", "10.2.2.3")))
        found = dd.discover_dns_addresses(
            env={}, config_text="",
            socket_candidates=[],
            interface_candidates=["10.3.3.3"])
        self.assertEqual((found.source, found.addresses),
                         ("interfaces", ("10.3.3.3",)))

    def test_manual_validation(self):
        self.assertEqual(dd.parse_manual("10.0.0.2, 10.0.0.2, fd00::2"),
                         ("10.0.0.2", "fd00::2"))
        with self.assertRaises(ValueError):
            dd.parse_manual("0.0.0.0")
        with self.assertRaises(ValueError):
            dd.parse_manual("not-an-ip")


os.environ["AGH_DNS_IPS"] = "10.20.30.40,10.20.30.41,fd00::40"
os.environ["AGH_PROXY_LISTEN_IP"] = "10.20.30.40"
os.environ["AGH_PROXY_LISTEN_PORT"] = "18088"
os.environ["AGH_UPSTREAM_IP"] = "127.0.0.1"
os.environ["AGH_UPSTREAM_PORT"] = "18089"
os.environ["AGH_CONTAINER"] = "example-adguard"
proxy = importlib.import_module("monitores_proxy")


class ReferencePrototypeTests(unittest.TestCase):
    def test_titles_and_cards_generated_for_n_addresses(self):
        self.assertEqual(proxy.DNS_KEYS, ("dns1", "dns2", "dns3"))
        self.assertIn("DNS 1 · 10.20.30.40", proxy.SCRIPT)
        self.assertIn("DNS 3 · fd00::40", proxy.SCRIPT)
        self.assertNotIn("__DNS_CARDS_JSON__", proxy.SCRIPT)
        self.assertIn("dns3", proxy.CARDS_TAM_IDS)

    def test_nft_counters_for_v4_and_v6(self):
        table = proxy.build_nft_table(
            ("172.16.9.10", "fd00::10"), "example_metrics", 5353)
        self.assertIn("table inet example_metrics", table)
        self.assertIn("counter dns1_in", table)
        self.assertIn("counter dns2_out", table)
        self.assertIn("ip daddr 172.16.9.10", table)
        self.assertIn("ip6 saddr fd00::10", table)
        self.assertIn("th dport 5353", table)
        self.assertNotIn("drop", table)

    def test_card_size_validation(self):
        valid = {"dns3": {"largura": 258, "altura": 117}}
        self.assertEqual(proxy.validar_tamanhos(valid), valid)
        with self.assertRaises(ValueError):
            proxy.validar_tamanhos({"unknown": {"altura": 117}})
        with self.assertRaises(ValueError):
            proxy.validar_tamanhos({"dns1": {"altura": 1000}})


    def test_server_temperature_sysfs_preference(self):
        with tempfile.TemporaryDirectory() as tmp:
            def write(rel, text):
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text)
            write("hwmon/hwmon0/name", "acpitz\n")
            write("hwmon/hwmon0/temp1_input", "27800\n")
            write("hwmon/hwmon1/name", "coretemp\n")
            write("hwmon/hwmon1/temp1_label", "Package id 0\n")
            write("hwmon/hwmon1/temp1_input", "47000\n")
            write("hwmon/hwmon1/temp2_label", "Core 0\n")
            write("hwmon/hwmon1/temp2_input", "33000\n")
            write("thermal/thermal_zone2/type", "x86_pkg_temp\n")
            write("thermal/thermal_zone2/temp", "99000\n")
            temp = proxy._server_temperature(
                os.path.join(tmp, "hwmon"),
                os.path.join(tmp, "thermal"))
            self.assertEqual(temp["current"], 47.0)
            self.assertEqual(temp["cores"], [33.0])
            self.assertEqual(temp["source"], "coretemp")
            self.assertNotIn("Server temperature", proxy.SCRIPT)
            self.assertNotIn("montarTemperatura", proxy.SCRIPT)
            self.assertNotIn("temp-grafico", proxy.SCRIPT)
            self.assertIn("med-cpu-temp-valor", proxy.SCRIPT)

    def test_server_temperature_absent(self):
        self.assertIsNone(proxy._server_temperature(
            "/does/not/exist", "/does/not/exist"))
        self.assertEqual(proxy._fmt_temp(None), "—")

    def test_temperature_1s_cache_and_history_cap(self):
        values = iter([40.0, 42.5])
        original = proxy._server_temperature
        proxy._server_temperature = lambda *a, **k: {
            "current": next(values), "cores": [39.0],
            "source": "coretemp"}
        try:
            with proxy._lock:
                proxy._hist["temp"] = [39.0] * proxy.TEMP_HIST_MAX
                proxy._temp_extremos.update(min=None, max=None)
                proxy._temp_estado.update(ts=0.0, data=None)
            block = proxy._sample_temperature()
            self.assertEqual(block["current"], 40.0)
            self.assertEqual(len(block["hist"]),
                             proxy.TEMP_HIST_MAX)
            self.assertEqual(proxy.temperature_now()["current"],
                             40.0)  # cache, no new read
            block = proxy._sample_temperature()
            self.assertEqual((block["min"], block["max"]),
                             (40.0, 42.5))
            self.assertIn("/__reference-temperature", proxy.SCRIPT)
            self.assertIn("}, 1000);", proxy.SCRIPT)
            self.assertIn("med-cpu-temp-detalhe", proxy.SCRIPT)
        finally:
            proxy._server_temperature = original
            with proxy._lock:
                proxy._hist["temp"] = []
                proxy._temp_extremos.update(min=None, max=None)
                proxy._temp_estado.update(ts=0.0, data=None)

    def test_history_persists_across_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig = proxy.HISTORICO_FILE
            proxy.HISTORICO_FILE = os.path.join(tmp, "hist.json")
            try:
                with proxy._lock:
                    proxy._hist["cpu"] = [0.1, 0.2]
                    proxy._hist["temp"] = [44.0, 45.0]
                proxy._salvar_historico()
                with proxy._lock:
                    proxy._hist["cpu"] = []
                    proxy._hist["temp"] = []
                self.assertTrue(proxy._carregar_historico())
                self.assertEqual(proxy._hist["cpu"], [0.1, 0.2])
                self.assertEqual(proxy._hist["temp"],
                                 [44.0, 45.0])
            finally:
                proxy.HISTORICO_FILE = orig
                with proxy._lock:
                    proxy._hist["cpu"] = []
                    proxy._hist["temp"] = []

    def test_metrics_require_a_session_cookie(self):
        self.assertFalse(proxy.session_ok(""))


if __name__ == "__main__":
    unittest.main()
