import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ax_nmap.core.validation import ValidationError, normalize_ports, normalize_target, validate_proxy_uri
from ax_nmap.scanner.parser import parse_nmap_xml
from ax_nmap.scanner.analyzer import analyze_scan
from ax_nmap.reports.generator import generate_reports
from ax_nmap.proxy.manager import ProxyManager
from ax_nmap.scanner.engine import NmapEngine, ScanError
from ax_nmap.core.targets import TargetManager
from ax_nmap.core.config import ConfigManager
from ax_nmap.network.utils import dns_lookup


SAMPLE_XML = '''<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95" args="nmap -sT 192.0.2.10" start="100" startstr="now">
 <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
  <hostnames><hostname name="server.example.test" type="PTR"/></hostnames>
  <ports><extraports state="closed" count="98"><extrareasons reason="conn-refused" count="98"/></extraports>
   <extraports state="filtered" count="5"><extrareasons reason="no-response" count="5"/></extraports>
   <port protocol="tcp" portid="23"><state state="open" reason="syn-ack"/><service name="telnet" product="TestTelnet" version="1.2"/></port>
   <port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="https" product="TestTLS" version="2.0"/><script id="ssl-cert" output="Subject: commonName=test.example.test; Not valid after: 2026-01-01T00:00:00"/></port></ports>
  <script id="smb-protocols" output="dialects: NT LM 0.12 (SMBv1) [dangerous, but default]"/>
 </host><runstats><finished exit="success"/></runstats>
</nmaprun>'''


class ValidationTests(unittest.TestCase):
    def test_target_ipv4_domain_cidr(self):
        self.assertEqual(normalize_target('192.0.2.1'), '192.0.2.1')
        self.assertEqual(normalize_target('Example.COM'), 'example.com')
        self.assertEqual(normalize_target('192.0.2.0/28'), '192.0.2.0/28')
        with self.assertRaises(ValidationError):
            normalize_target('192.0.2.0/24')
        with self.assertRaises(ValidationError):
            normalize_target('192.0.2.1;whoami')

    def test_ports(self):
        self.assertEqual(normalize_ports('443,80,8000-8002'), '80,443,8000,8001,8002')
        with self.assertRaises(ValidationError):
            normalize_ports('22;id')
        with self.assertRaises(ValidationError):
            normalize_ports('0')

    def test_proxy_uri(self):
        self.assertEqual(validate_proxy_uri('SOCKS5://127.0.0.1:1080'), 'socks5://127.0.0.1:1080')
        with self.assertRaises(ValidationError):
            validate_proxy_uri('http://user:pass@127.0.0.1:8080')


class ParserAnalyzerTests(unittest.TestCase):
    def test_parse_and_analyze(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sample.xml'
            path.write_text(SAMPLE_XML, encoding='utf-8')
            parsed = parse_nmap_xml(path)
        self.assertEqual(parsed['version'], '7.95')
        self.assertEqual(len(parsed['hosts']), 1)
        self.assertEqual(parsed['hosts'][0]['port_state_counts']['closed'], 98)
        self.assertEqual(parsed['hosts'][0]['port_state_counts']['filtered'], 5)
        self.assertEqual(parsed['hosts'][0]['port_state_counts']['open'], 2)
        result = analyze_scan(parsed)
        titles = {f['title'] for f in result['findings']}
        self.assertIn('Layanan TELNET terbuka', titles)
        self.assertIn('Sertifikat TLS sudah kedaluwarsa', titles)
        self.assertIn('SMBv1 terindikasi aktif', titles)
        self.assertIn('Banner layanan tercatat', titles)
        self.assertEqual(result['overall'], 'HIGH')
        # A service banner is not automatically treated as a vulnerability.
        self.assertFalse(any('CVE' in f['title'] for f in result['findings']))

    def test_reports_export_three_formats(self):
        sample = {
            'scan_id': 'test-scan', 'target': '192.0.2.1', 'profile': 'quick',
            'created_at': '2026-12-30T01:00:00+07:00', 'elapsed_seconds': 1.0,
            'nmap_version': '7.95', 'scan': {'hosts': []},
            'analysis': {'overall': 'INFO', 'severity_counts': {'INFO': 0, 'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}, 'findings': []}
        }
        with tempfile.TemporaryDirectory() as tmp:
            from ax_nmap.reports import generator
            with patch.object(generator, 'REPORTS_DIR', Path(tmp)):
                paths = generate_reports(sample)
            self.assertEqual(set(paths), {'json', 'txt', 'html'})
            for file_path in paths.values():
                self.assertTrue(Path(file_path).is_file())
            self.assertEqual(json.loads(Path(paths['json']).read_text())['target'], '192.0.2.1')


class ProxyTests(unittest.TestCase):
    def test_import_deduplicate_and_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            from ax_nmap.proxy import manager as proxy_module
            with patch.object(proxy_module, 'PROXY_DIR', Path(tmp)):
                pm = ProxyManager()
                source = Path(tmp) / 'input.txt'
                source.write_text('# comment\nhttp://127.0.0.1:8080\ninvalid\nsocks5://127.0.0.1:1080\nhttp://127.0.0.1:8080\n')
                self.assertEqual(pm.import_file(source), 2)
                records = pm.list_proxies()
                records[0]['status'] = 'active'
                pm._save(records)
                self.assertEqual(pm.clear_inactive(), 1)
                self.assertEqual(len(pm.list_proxies()), 1)
                self.assertTrue(pm.active_path.exists())
                self.assertTrue(pm.inactive_path.exists())


    def test_http_proxy_check_with_mock_opener(self):
        class FakeResponse:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        class FakeOpener:
            def open(self, request, timeout):
                return FakeResponse()
        with tempfile.TemporaryDirectory() as tmp:
            from ax_nmap.proxy import manager as proxy_module
            with patch.object(proxy_module, "PROXY_DIR", Path(tmp)):
                manager = ProxyManager()
                with patch("ax_nmap.proxy.manager.urllib.request.build_opener", return_value=FakeOpener()):
                    ok, detail = manager._check_one("http://127.0.0.1:8080", 1.0)
        self.assertTrue(ok)
        self.assertIn("200", detail)


    def test_proxy_selection_toggle(self):
        with tempfile.TemporaryDirectory() as tmp:
            from ax_nmap.core import config as config_module
            from ax_nmap.proxy import manager as proxy_module
            with patch.object(config_module, "CONFIG_DIR", Path(tmp) / "config"), \
                 patch.object(proxy_module, "PROXY_DIR", Path(tmp) / "proxy"):
                manager = ProxyManager()
                manager._save([{"uri": "http://127.0.0.1:8080", "status": "active", "latency_ms": 10}])
                self.assertIsNone(manager.choose_active())
                manager.set_enabled(True)
                self.assertEqual(manager.choose_active()["uri"], "http://127.0.0.1:8080")
                manager.set_enabled(False)
                self.assertIsNone(manager.choose_active())


class ScannerEngineTests(unittest.TestCase):
    def test_command_builder_uses_safe_nse_allowlist(self):
        from pathlib import Path
        with patch("ax_nmap.scanner.engine.get_nmap_status", return_value=(True, "Nmap version 7.95", "/usr/bin/nmap")), \
             patch.object(NmapEngine, "_is_root", return_value=False):
            command = NmapEngine().build_command("192.0.2.10", "standard", Path("/tmp/out.xml"), use_nse=True)
        self.assertIn("-sT", command)
        self.assertIn("--script", command)
        scripts = command[command.index("--script") + 1].split(",")
        self.assertTrue(set(scripts).issubset({
            "ssl-cert", "http-headers",
            "ssh2-enum-algos", "smb-protocols", "smb2-security-mode", "dns-recursion"
        }))
        self.assertNotIn("vuln", command)

    def test_unprivileged_udp_is_rejected(self):
        from pathlib import Path
        with patch("ax_nmap.scanner.engine.get_nmap_status", return_value=(True, "Nmap version 7.95", "/usr/bin/nmap")), \
             patch.object(NmapEngine, "_is_root", return_value=False):
            with self.assertRaises(ScanError):
                NmapEngine().build_command("192.0.2.10", "udp", Path("/tmp/out.xml"))

    def test_hostname_resolution_respects_target_limit(self):
        from pathlib import Path
        fake_records = [(None, None, None, None, (f"192.0.2.{n}", 0)) for n in range(1, 18)]
        with patch("ax_nmap.scanner.engine.get_nmap_status", return_value=(True, "Nmap version 7.95", "/usr/bin/nmap")), \
             patch("ax_nmap.scanner.engine.socket.getaddrinfo", return_value=fake_records):
            with self.assertRaises(ScanError):
                NmapEngine().build_command("many.example", "quick", Path("/tmp/out.xml"))

    def test_comprehensive_hostname_must_resolve_to_one_address(self):
        from pathlib import Path
        fake_records = [
            (None, None, None, None, ("192.0.2.20", 0)),
            (None, None, None, None, ("192.0.2.21", 0)),
        ]
        with patch("ax_nmap.scanner.engine.get_nmap_status", return_value=(True, "Nmap version 7.95", "/usr/bin/nmap")), \
             patch("ax_nmap.scanner.engine.socket.getaddrinfo", return_value=fake_records):
            with self.assertRaises(ScanError):
                NmapEngine().build_command("dual.example", "comprehensive", Path("/tmp/out.xml"))

    def test_engine_run_with_fake_nmap_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_nmap = bin_dir / "nmap"
            fake_nmap.write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib, sys\n"
                "if '--version' in sys.argv:\n"
                " print('Nmap version 7.95 (fake test executable)')\n"
                "else:\n"
                " p = pathlib.Path(sys.argv[sys.argv.index('-oX') + 1])\n"
                f" p.write_text({SAMPLE_XML!r}, encoding='utf-8')\n"
                " print('Fake Nmap scan complete')\n",
                encoding="utf-8",
            )
            fake_nmap.chmod(fake_nmap.stat().st_mode | stat.S_IXUSR)
            scan_dir = root / "scans"
            with patch.dict(os.environ, {"PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")}), \
                 patch("ax_nmap.scanner.engine.SCANS_DIR", scan_dir):
                result = NmapEngine().run("192.0.2.10", "quick", use_nse=False)
            self.assertEqual(result["target"], "192.0.2.10")
            self.assertEqual(result["nmap_version"], "7.95")
            self.assertTrue(Path(result["xml_file"]).is_file())
            self.assertEqual(len(result["scan"]["hosts"]), 1)
            self.assertIn("HIGH", result["analysis"]["severity_counts"])


class TargetAndNetworkTests(unittest.TestCase):
    def test_config_manager_set_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            from ax_nmap.core import config as config_module
            with patch.object(config_module, "CONFIG_DIR", Path(tmp)):
                config = ConfigManager()
                config.set_value("default_ports", "22,80,443")
                config.set_value("scan_timeout_seconds", 1200)
                self.assertEqual(config.data["default_ports"], "22,80,443")
                self.assertEqual(config.data["scan_timeout_seconds"], 1200)
                self.assertTrue((Path(tmp) / "config.json").is_file())

    def test_target_manager_add_list_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            from ax_nmap.core import targets as targets_module
            with patch.object(targets_module, "CONFIG_DIR", Path(tmp)):
                manager = TargetManager()
                entry = manager.add("192.0.2.12", "lab")
                self.assertEqual(entry["target"], "192.0.2.12")
                self.assertTrue(manager.is_authorized("192.0.2.12"))
                self.assertEqual(len(manager.list_targets()), 1)
                self.assertTrue(manager.remove("192.0.2.12"))
                self.assertFalse(manager.is_authorized("192.0.2.12"))

    def test_dns_lookup_with_resolver_mock(self):
        fake_info = [(None, None, None, None, ("192.0.2.50", 0))]
        with patch("ax_nmap.network.utils.socket.getaddrinfo", return_value=fake_info), \
             patch("ax_nmap.network.utils.socket.gethostbyaddr", return_value=("test.example", [], [])):
            result = dns_lookup("test.example")
        self.assertEqual(result["addresses"], ["192.0.2.50"])
        self.assertEqual(result["reverse"], "test.example")


if __name__ == '__main__':
    unittest.main(verbosity=2)
