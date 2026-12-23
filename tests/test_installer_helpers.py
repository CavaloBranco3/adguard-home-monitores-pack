#!/usr/bin/env python3
"""Tests for the add-on installer helpers (fictional data only)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def run_plan(inspect, upstream=18088, forced=""):
    out = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "docker_plan.py"),
         "adguardhome", str(upstream), forced],
        input=json.dumps([inspect]), capture_output=True, text=True,
        check=True)
    return json.loads(out.stdout)


INSPECT = {
    "Config": {
        "Image": "adguard/adguardhome:latest",
        "Env": ["TZ=America/Sao_Paulo"],
        "Labels": {"com.example": "x"},
        "Cmd": ["--no-check-update"],
    },
    "HostConfig": {
        "NetworkMode": "bridge",
        "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
        "Binds": ["/srv/agh/work:/opt/adguardhome/work",
                  "/srv/agh/conf:/opt/adguardhome/conf"],
        "PortBindings": {
            "53/tcp": [{"HostIp": "", "HostPort": "53"}],
            "53/udp": [{"HostIp": "", "HostPort": "53"}],
            "80/tcp": [{"HostIp": "", "HostPort": "8080"}],
            "853/tcp": [{"HostIp": "", "HostPort": "853"}],
        },
    },
    "Mounts": [],
    "NetworkSettings": {"Networks": {}},
}


class DockerPlanTests(unittest.TestCase):
    def test_web_moves_to_loopback_dns_preserved(self):
        plan = run_plan(INSPECT)
        self.assertEqual(plan["web_container_port"], 80)
        args = plan["create_args"]
        self.assertIn("127.0.0.1:18088:80/tcp", args)
        self.assertIn("53:53/udp", args)
        self.assertIn("53:53/tcp", args)
        self.assertIn("853:853/tcp", args)
        self.assertNotIn("8080:80/tcp", args)
        self.assertIn("/srv/agh/work:/opt/adguardhome/work", args)
        self.assertIn("unless-stopped", args)
        self.assertEqual(args[-2:], ["adguard/adguardhome:latest",
                                     "--no-check-update"])
        self.assertEqual(len(plan["dns_bindings"]), 2)

    def test_ambiguous_web_port(self):
        inspect = json.loads(json.dumps(INSPECT))
        inspect["HostConfig"]["PortBindings"]["3000/tcp"] = [
            {"HostIp": "", "HostPort": "3000"}]
        inspect["HostConfig"]["PortBindings"]["9090/tcp"] = [
            {"HostIp": "", "HostPort": "9090"}]
        del inspect["HostConfig"]["PortBindings"]["80/tcp"]
        plan = run_plan(inspect)
        self.assertEqual(plan["web_container_port"], 3000)  # preferred
        plan = run_plan(inspect, forced="9090")
        self.assertEqual(plan["web_container_port"], 9090)
        self.assertIn("127.0.0.1:18088:9090/tcp", plan["create_args"])

    def test_unsupported_feature_reported(self):
        inspect = json.loads(json.dumps(INSPECT))
        inspect["HostConfig"]["Links"] = ["/other:/other"]
        plan = run_plan(inspect)
        self.assertIn("links", plan["unsupported"])


class HttpAddressTests(unittest.TestCase):
    def run_helper(self, *args):
        return subprocess.run(
            [sys.executable,
             os.path.join(ROOT, "scripts", "set_http_address.py"), *args],
            capture_output=True, text=True, check=True).stdout.strip()

    def test_read_and_rewrite_only_http_address(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".yaml", delete=False) as fh:
            fh.write("http:\n  address: 0.0.0.0:80\n  session_ttl: 720h\n"
                     "dns:\n  port: 53\n")
            path = fh.name
        try:
            self.assertEqual(self.run_helper(path), "0.0.0.0:80")
            self.assertEqual(
                self.run_helper(path, "127.0.0.1:18088"), "0.0.0.0:80")
            text = open(path).read()
            self.assertIn("address: 127.0.0.1:18088", text)
            self.assertIn("session_ttl: 720h", text)
            self.assertIn("port: 53", text)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
