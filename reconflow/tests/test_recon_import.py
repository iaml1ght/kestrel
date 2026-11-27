"""ffuf/nmap import: normalization, scope filtering, coverage merge."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reconflow.core import Scope, parse_pattern
from reconflow.recon_import import (
    ReconImportError,
    import_recon,
    parse_ffuf,
    parse_nmap,
)

FFUF = {
    "commandline": "ffuf -w words -u https://app.example/FUZZ",
    "version": "2.1.0",
    "results": [
        {
            "input": "admin",
            "position": 1,
            "status": 200,
            "length": 1234,
            "words": 42,
            "lines": 7,
            "content-type": "text/html",
            "redirectlocation": "/login",
            "duration": [0, 123456],
            "url": "https://app.example/admin",
        },
        {
            "input": "admin",
            "position": 1,
            "status": 200,
            "url": "https://app.example/admin",
        },
        {
            "input": "api",
            "status": 401,
            "url": "https://app.example/api?x=1",
        },
        {
            "input": "bad",
            "status": 200,
            "url": "/relative",
        },
    ],
}

NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <status state="up"/>
    <address addr="93.184.216.34" addrtype="ipv4"/>
    <hostnames><hostname name="app.example"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.25" tunnel="ssl"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def _scope(*hosts: str) -> Scope:
    return Scope(
        program="import-test",
        authorized=True,
        include=tuple(parse_pattern(host) for host in hosts),
    )


class ParserTests(unittest.TestCase):
    def test_ffuf_fields_and_duration(self):
        report = parse_ffuf(FFUF)
        self.assertEqual(len(report.hits), 2)
        first = report.hits[0]
        self.assertEqual(first.url, "https://app.example/admin")
        self.assertEqual(first.status, 200)
        self.assertEqual(first.content_type, "text/html")
        self.assertEqual(first.duration, 0.000123456)
        self.assertTrue(any("duplicate" in warning for warning in report.warnings))
        self.assertTrue(any("not an absolute" in warning for warning in report.warnings))

    def test_ffuf_rejects_missing_results(self):
        with self.assertRaises(ReconImportError):
            parse_ffuf({"version": "2.1.0"})
        with self.assertRaises(ReconImportError):
            parse_ffuf("not json at all")

    def test_nmap_extracts_web_surfaces_only(self):
        report = parse_nmap(NMAP)
        self.assertEqual(len(report.hosts), 1)
        urls = report.surfaces()
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0]["url"], "https://app.example/")
        self.assertEqual(urls[0]["port"], 443)
        self.assertEqual(urls[0]["service"], "https")
        self.assertEqual(urls[0]["product"], "nginx")

    def test_nmap_accepts_standard_doctype(self):
        document = NMAP.replace('<?xml version="1.0"?>', '<?xml version="1.0"?>\n<!DOCTYPE nmaprun>')
        report = parse_nmap(document)
        self.assertEqual(report.surfaces()[0]["url"], "https://app.example/")

    def test_nmap_rejects_dtd(self):
        with self.assertRaises(ReconImportError):
            parse_nmap('<!DOCTYPE foo [<!ENTITY x "y">]><nmaprun/>')
        with self.assertRaises(ReconImportError):
            parse_nmap('<!DOCTYPE nmaprun SYSTEM "http://attacker.test/nmap.dtd"><nmaprun/>')


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root.mkdir(exist_ok=True)
        (self.root / "coverage.json").write_text(
            json.dumps({
                "target": "app.example",
                "entries": [
                    {"surface": "GET /admin", "status": "TESTED", "reason": "already done"},
                ],
            }),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_import_merges_ranking_and_preserves_coverage(self):
        summary = import_recon(
            self.root,
            config=type("Cfg", (), {"scope": _scope("app.example")})(),
            ffuf=FFUF,
            nmap=NMAP,
        )
        self.assertEqual(summary["kept"], 3)
        self.assertEqual(summary["ranked_added"], 3)
        self.assertGreaterEqual(summary["coverage_seeded"], 1)
        ranking = json.loads((self.root / "priority-ranking.json").read_text(encoding="utf-8"))
        self.assertEqual(len(ranking), 3)
        coverage = json.loads((self.root / "coverage.json").read_text(encoding="utf-8"))
        statuses = {entry["surface"]: entry["status"] for entry in coverage["entries"]}
        self.assertEqual(statuses["GET /admin"], "TESTED")
        self.assertEqual(statuses["GET /api"], "NOT_TESTED")

    def test_out_of_scope_surfaces_are_dropped(self):
        summary = import_recon(
            self.root,
            config=type("Cfg", (), {"scope": _scope("app.example")})(),
            ffuf={
                "results": [
                    {"url": "https://evil.example/admin", "status": 200},
                    {"url": "https://app.example/ok", "status": 200},
                ]
            },
        )
        self.assertEqual(summary["kept"], 1)
        self.assertEqual(summary["out_of_scope"], 1)
        ranking = json.loads((self.root / "priority-ranking.json").read_text(encoding="utf-8"))
        self.assertEqual([item["url"] for item in ranking], ["https://app.example/ok"])

    def test_reimport_updates_without_duplicates(self):
        cfg = type("Cfg", (), {"scope": _scope("app.example")})()
        import_recon(self.root, config=cfg, ffuf=FFUF)
        summary = import_recon(self.root, config=cfg, ffuf=FFUF)
        self.assertEqual(summary["ranked_added"], 0)
        ranking = json.loads((self.root / "priority-ranking.json").read_text(encoding="utf-8"))
        self.assertEqual(len(ranking), 2)

    def test_requires_a_source(self):
        with self.assertRaises(ReconImportError):
            import_recon(self.root, config=None)


if __name__ == "__main__":
    unittest.main()
