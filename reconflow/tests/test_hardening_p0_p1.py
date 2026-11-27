"""Comprehensive regression & KPI tests for P0 + P1 hardening upgrades."""
from __future__ import annotations

import datetime
import gzip
import hashlib
import http.client
import io
import json
import os
import socket
import ssl
import stat
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from reconflow.accounts import ALIVE, Account, AccountStore, AuthCanary, CanaryService
from reconflow.authflow import AuthProfile, AuthRunner, HitlQueue
from reconflow.bridge import verify_exchange_evidence
from reconflow.core import Config, IdentityConfig, RateLimitConfig, RunConfig, Scope, parse_pattern
from reconflow.dashboard import serve_dashboard
from reconflow.digest import build_morning_digest, clear_digest_cache
from reconflow.gatekeeper import ExchangeStore, GatekeeperServer, redact_headers_at_rest
from reconflow.mailbox import ImapMailSource
from reconflow.mcp_server import KestrelMCPServer, serve_stdio
from reconflow.net import RateLimiter, _decode_body, clear_dns_cache, get_ssl_context, http_request
from reconflow.oob import OobCorrelator
from reconflow.scope_tools import NmapOptions, build_nmap

REPO_ROOT = Path(__file__).resolve().parents[2]
KESTREL_BIN = REPO_ROOT / "kestrel-skills" / "bin" / "kestrel"


def _make_self_signed_cert(tmp_dir: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_dir / "cert.pem"
    key_path = tmp_dir / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class MorningDigestPerfAndFailClosedTests(unittest.TestCase):
    def test_100_packets_5000_exchanges_fast_and_cached(self):
        clear_digest_cache()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "perf"
            (root / "packets").mkdir(parents=True)
            lines = []
            for i in range(5000):
                body = f'{{"id":{i},"secret":"val-{i}"}}'
                lines.append(
                    json.dumps({
                        "id": f"ex-{i}",
                        "host": "api.perf.test",
                        "status": 200,
                        "response_body": body,
                        "response_sha256": hashlib.sha256(body.encode()).hexdigest(),
                    })
                )
            (root / "exchanges.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
            for p in range(100):
                body = f'{{"id":{p},"secret":"val-{p}"}}'
                pkt = {
                    "kind": "kestrel.finding/1",
                    "id": f"pkt-{p:03d}",
                    "title": f"BOLA read #{p}",
                    "verdict": "CONFIRMED",
                    "asset": {"component": f"/api/item/{p}"},
                    "impact": {"data": "email", "who": "any user"},
                    "evidence": {
                        "requests": [{
                            "role": "attacker",
                            "http_exchange_id": f"ex-{p}",
                            "response_excerpt": f"val-{p}",
                            "response_sha256": hashlib.sha256(body.encode()).hexdigest(),
                        }]
                    },
                }
                (root / "packets" / f"pkt-{p:03d}.json").write_text(json.dumps(pkt), encoding="utf-8")

            kbin = KESTREL_BIN if KESTREL_BIN.is_file() else None
            t0 = time.perf_counter()
            d1 = build_morning_digest(root, kestrel_bin=kbin)
            cold_s = time.perf_counter() - t0

            t1 = time.perf_counter()
            d2 = build_morning_digest(root, kestrel_bin=kbin)
            warm_s = time.perf_counter() - t1

            self.assertEqual(d1["overview"]["exchanges_logged"], 5000)
            self.assertEqual(d1["overview"]["packets_total"], 100)
            self.assertEqual(d2["overview"]["packets_total"], 100)
            # With single-pass streaming + in-process kestrel.packet.validate:
            self.assertLess(cold_s, 1.0, f"cold digest too slow: {cold_s:.3f}s")
            self.assertLess(warm_s, 0.1, f"warm digest too slow: {warm_s:.3f}s")

    def test_strict_kestrel_and_missing_binary_fail_closed(self):
        clear_digest_cache()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "strict"
            (root / "packets").mkdir(parents=True)
            body = '{"email":"a@b.test"}'
            sha = hashlib.sha256(body.encode()).hexdigest()
            (root / "exchanges.jsonl").write_text(
                json.dumps({"id": "ex-1", "host": "a.test", "status": 200, "response_body": body, "response_sha256": sha}) + "\n",
                encoding="utf-8",
            )
            (root / "packets" / "p1.json").write_text(json.dumps({
                "kind": "kestrel.finding/1",
                "id": "p1",
                "title": "BOLA email leak",
                "verdict": "CONFIRMED",
                "evidence": {"requests": [{"role": "attacker", "http_exchange_id": "ex-1", "response_excerpt": "a@b.test", "response_sha256": sha}]},
            }), encoding="utf-8")

            # 1) strict_kestrel=True with no kestrel_bin must demote CONFIRMED
            d_strict = build_morning_digest(root, kestrel_bin=None, strict_kestrel=True, use_cache=False)
            self.assertEqual(d_strict["overview"]["confirmed_total"], 0)
            self.assertEqual(d_strict["overview"]["suspect_total"], 1)
            self.assertTrue(d_strict["suspect"][0]["demoted_from_confirmed"])

            # 2) Nonexistent kestrel_bin must fail closed
            d_bad = build_morning_digest(root, kestrel_bin=root / "nonexistent-kestrel", use_cache=False)
            self.assertEqual(d_bad["overview"]["confirmed_total"], 0)
            self.assertTrue(d_bad["suspect"][0]["demoted_from_confirmed"])


class ExchangeStoreHardeningTests(unittest.TestCase):
    def test_ring_eviction_preserves_disk_lookup_and_redacts_with_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "exchanges.jsonl"
            store = ExchangeStore(log, max_items=3, max_ram_bytes=1024 * 1024)
            ids = []
            for idx in range(6):
                tok = f"Bearer secret-token-owner-{idx}"
                row = store.record(
                    method="GET",
                    url=f"http://127.0.0.1/item/{idx}",
                    host="127.0.0.1",
                    req_headers={"Authorization": tok, "Cookie": f"sid=rawcookie-{idx}"},
                    status=200,
                    resp_headers={"Set-Cookie": f"sess=respsecret-{idx}"},
                    body=f'{{"idx":{idx}}}'.encode(),
                )
                ids.append(row["id"])

            # File permissions must be 0600 and contain zero raw tokens
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            raw_disk = log.read_text(encoding="utf-8")
            for idx in range(6):
                self.assertNotIn(f"secret-token-owner-{idx}", raw_disk)
                self.assertNotIn(f"rawcookie-{idx}", raw_disk)
                self.assertNotIn(f"respsecret-{idx}", raw_disk)

            # RAM is strictly bounded to 3, but evicted id #0 is still retrievable from disk
            self.assertEqual(store.count(), 3)
            self.assertEqual(store.stats()["evicted"], 3)
            evicted = store.get(ids[0])
            self.assertIsNotNone(evicted)
            self.assertEqual(evicted["response_body"], '{"idx":0}')

            # Principal distinctness preserved via sha256 fingerprint
            h0 = evicted["request_headers"]["Authorization"]
            h1 = store.get(ids[1])["request_headers"]["Authorization"]
            self.assertTrue(h0.startswith("Bearer [REDACTED:sha256="))
            self.assertNotEqual(h0, h1)

            # verify_exchange_evidence finds evicted exchange via store.get()
            ok, probs = verify_exchange_evidence(
                {"evidence": {"requests": [{"http_exchange_id": ids[0], "response_excerpt": '"idx":0'}]}},
                store=store,
            )
            self.assertTrue(ok, probs)

    def test_log_rotation_preserves_old_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "exchanges.jsonl"
            store = ExchangeStore(log, max_items=2, max_log_bytes=300)
            first = store.record(
                method="GET", url="http://127.0.0.1/0", host="127.0.0.1",
                req_headers={}, status=200, resp_headers={}, body=b"A" * 200,
            )
            for i in range(1, 5):
                store.record(
                    method="GET", url=f"http://127.0.0.1/{i}", host="127.0.0.1",
                    req_headers={}, status=200, resp_headers={}, body=b"B" * 200,
                )
            self.assertGreaterEqual(store.stats()["rotations"], 1)
            reloaded = store.get(first["id"])
            self.assertIsNotNone(reloaded)
            self.assertEqual(reloaded["response_body"], "A" * 200)


class _HardeningUpstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen_methods: list[str] = []
    seen_headers: list[dict[str, str]] = []

    def _reply(self) -> None:
        type(self).seen_methods.append(self.command)
        type(self).seen_headers.append({k.lower(): v for k, v in self.headers.items()})
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        if self.path == "/gzip-bomb":
            # 512 KB of zeros compresses to ~600 bytes
            raw = gzip.compress(b"Z" * (512 * 1024))
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path == "/big-gzip":
            # High-entropy-ish payload so compressed size exceeds max_body_bytes (4096)
            raw = gzip.compress(os.urandom(8192))
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        body = json.dumps({"method": self.command, "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _reply
    do_POST = _reply
    do_PATCH = _reply
    do_OPTIONS = _reply

    def log_message(self, *args):
        return


class GatekeeperHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.log = self.root / "exchanges.jsonl"
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _HardeningUpstream)
        self.up_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()

        cfg = Config(
            scope=Scope(
                program="gk-hard",
                authorized=True,
                include=(parse_pattern("127.0.0.1"),),
                allow_private=True,
            ),
            run=RunConfig(timeout=5.0, max_body_bytes=4096, max_request_bytes=1024, verify_tls=False),
            identity=IdentityConfig(user_agent="hard/1.0", headers={"X-Researcher": "n3on"}),
            rate_limit=RateLimitConfig(requests_per_second=100.0, burst=100.0),
        )
        self.gk = GatekeeperServer(("127.0.0.1", 0), cfg, exchange_log=self.log)
        self.gk_port = self.gk.server_address[1]
        threading.Thread(target=self.gk.serve_forever, daemon=True).start()

    def tearDown(self):
        self.gk.shutdown()
        self.gk.server_close()
        self.upstream.shutdown()
        self.upstream.server_close()
        self.tmp.cleanup()

    def _raw_req(self, method: str, target: str, body: bytes = b"", headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.gk_port, timeout=5.0)
        try:
            conn.request(method, target, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def test_patch_options_and_pool_reuse(self):
        s1, h1, b1 = self._raw_req("PATCH", f"http://127.0.0.1:{self.up_port}/user/1", body=b'{"a":1}')
        s2, h2, b2 = self._raw_req("OPTIONS", f"http://127.0.0.1:{self.up_port}/user/1")
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)
        self.assertEqual(json.loads(b1)["method"], "PATCH")
        self.assertEqual(json.loads(b2)["method"], "OPTIONS")
        self.assertIn("x-gatekeeper-exchange-id", h1)
        self.assertGreaterEqual(self.gk.pool.stats()["hits"], 1)

    def test_body_limit_413_and_bad_content_length_and_chunked(self):
        status, _, _ = self._raw_req("POST", f"http://127.0.0.1:{self.up_port}/upload", body=b"x" * 2048)
        self.assertEqual(status, 413)

        status2, _, _ = self._raw_req(
            "POST",
            f"http://127.0.0.1:{self.up_port}/upload",
            headers={"Transfer-Encoding": "chunked"},
        )
        self.assertEqual(status2, 501)

    def test_history_never_unredacts_and_api_rejects_non_loopback_host(self):
        self._raw_req(
            "GET",
            f"http://127.0.0.1:{self.up_port}/secret",
            headers={"Authorization": "Bearer super-secret-jwt-value"},
        )
        # ?redact=0 must NOT leak raw token
        status, _, data = self._raw_req("GET", "/_gatekeeper/history?redact=0")
        self.assertEqual(status, 200)
        self.assertNotIn(b"super-secret-jwt-value", data)

        # DNS rebinding Host must be rejected with 403
        s_reb, _, _ = self._raw_req("GET", "/_gatekeeper/status", headers={"Host": "evil.attacker.com"})
        self.assertEqual(s_reb, 403)

        # Metrics endpoint works on loopback
        s_met, _, met_raw = self._raw_req("GET", "/_gatekeeper/metrics")
        self.assertEqual(s_met, 200)
        met = json.loads(met_raw)
        self.assertIn("store", met)
        self.assertIn("pool", met)

    def test_gzip_bomb_is_bounded_and_truncated_gzip_strips_encoding(self):
        s_bomb, _, _ = self._raw_req("GET", f"http://127.0.0.1:{self.up_port}/gzip-bomb")
        self.assertEqual(s_bomb, 200)
        last = self.gk.store.query("")[-1]
        self.assertLessEqual(len(last["response_body"]), 4096)

        # Also directly test _decode_body cap
        bomb = gzip.compress(b"A" * 200_000)
        decoded = _decode_body(bomb, {"content-encoding": "gzip"}, max_bytes=1024)
        self.assertEqual(len(decoded), 1024)

        # Truncated gzip (>4096 wire bytes) must not keep Content-Encoding: gzip
        s_big, h_big, _ = self._raw_req("GET", f"http://127.0.0.1:{self.up_port}/big-gzip")
        self.assertEqual(s_big, 200)
        self.assertNotIn("content-encoding", h_big)

    def test_https_gateway_forwarding_records_exchange_and_injects_identity(self):
        cert_path, key_path = _make_self_signed_cert(self.root)
        tls_up = ThreadingHTTPServer(("127.0.0.1", 0), _HardeningUpstream)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        tls_up.socket = ctx.wrap_socket(tls_up.socket, server_side=True)
        tls_port = tls_up.server_address[1]
        threading.Thread(target=tls_up.serve_forever, daemon=True).start()
        try:
            _HardeningUpstream.seen_headers.clear()
            resp = http_request(
                f"https://127.0.0.1:{tls_port}/v1/profile",
                self.gk.scope,
                limiter=RateLimiter(100.0),
                proxy=f"http://127.0.0.1:{self.gk_port}",
                gateway_forward=True,
                headers={"Authorization": "Bearer tls-secret-token"},
                verify_tls=False,
            )
            self.assertEqual(resp.status, 200, resp.error)
            ex_id = resp.headers.get("x-gatekeeper-exchange-id")
            self.assertTrue(ex_id, "HTTPS gateway forwarding must return X-Gatekeeper-Exchange-Id")
            self.assertEqual(_HardeningUpstream.seen_headers[-1].get("x-researcher"), "n3on")
            stored = self.gk.store.get(ex_id)
            self.assertIsNotNone(stored)
            self.assertTrue(stored["url"].startswith("https://"))
            self.assertNotIn("tls-secret-token", self.log.read_text(encoding="utf-8"))
        finally:
            tls_up.shutdown()
            tls_up.server_close()


class AccountsAndCanaryHardeningTests(unittest.TestCase):
    def test_0644_vault_rejected_and_concurrent_upserts_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "accounts.json"
            store = AccountStore(path)
            store.upsert(Account(slot="s0", email="s0@example.test", token="t0"))
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError):
                store.load()
            os.chmod(path, 0o600)

            # Concurrent upserts across threads must not lose any account
            errors = []

            def worker(idx: int) -> None:
                try:
                    store.upsert(Account(slot=f"u{idx}", email=f"u{idx}@example.test", token=f"tok-{idx}"))
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            self.assertEqual(len(store.load()), 13)

    def test_canary_runs_in_parallel_and_preserves_order(self):
        class _SlowHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                time.sleep(0.08)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                store = AccountStore(Path(tmp) / "accounts.json")
                slots = [f"acct-{i}" for i in range(6)]
                for s in slots:
                    store.upsert(Account(slot=s, email=f"{s}@example.test", token=f"tok-{s}"))
                scope = Scope("p", True, (parse_pattern("127.0.0.1"),), allow_private=True)
                canary = AuthCanary(scope, limiter=RateLimiter(1000.0))
                svc = CanaryService(store, canary, {"*": f"http://127.0.0.1:{srv.server_address[1]}/me"}, max_workers=6)
                t0 = time.perf_counter()
                res = svc.run_once(slots)
                dt = time.perf_counter() - t0
                self.assertEqual([r.slot for r in res], slots)
                self.assertTrue(all(r.verdict == ALIVE for r in res))
                # 6 * 0.08s = 0.48s serial; parallel must finish much faster
                self.assertLess(dt, 0.35, f"canary appeared serial: {dt:.3f}s")
        finally:
            srv.shutdown()
            srv.server_close()


class OobImapNmapAuthflowDashboardMcpTests(unittest.TestCase):
    def test_oob_correlator_bounded_and_fast(self):
        class _FakeSrc:
            def __init__(self, events):
                self._events = events

            def poll(self):
                return self._events

        tokens = [f"kestrel{i:06x}" for i in range(100)]
        events = [{"source": "test", "q": f"{tokens[i % 100]}.oast.pro", "n": i} for i in range(1000)]
        corr = OobCorrelator([_FakeSrc(events)], tokens=tokens, max_seen=50, max_hits_per_token=3)
        t0 = time.perf_counter()
        hits = corr.poll_once()
        dt = time.perf_counter() - t0
        self.assertEqual(len(hits), 1000)
        self.assertLessEqual(len(corr._seen), 50)
        self.assertLessEqual(len(corr.hits_for(tokens[0])), 3)
        self.assertLess(dt, 0.5, f"poll_once too slow: {dt:.3f}s")

    def test_imap_uidnext_and_batch_fetch(self):
        class _BatchIMAP:
            fetch_calls = 0
            search_all_calls = 0

            def __init__(self, host, port, timeout=None):
                pass

            def login(self, u, p):
                return ("OK", [b"ok"])

            def select(self, mbox, readonly=False):
                return ("OK", [b"50"])

            def status(self, mbox, query):
                return ("OK", [b'INBOX (UIDNEXT 51)'])

            def uid(self, cmd, *args):
                if cmd == "SEARCH":
                    if args[-1] == "ALL":
                        type(self).search_all_calls += 1
                    return ("OK", [" ".join(str(i) for i in range(1, 51)).encode()])
                if cmd == "FETCH":
                    type(self).fetch_calls += 1
                    rows = []
                    for i in range(1, 51):
                        raw = f"From: a@b.test\r\nTo: u@b.test\r\nSubject: m{i}\r\n\r\ncode {100000+i}\r\n".encode()
                        rows.append((f"{i} (UID {i} BODY[] {{{len(raw)}}}".encode(), raw))
                    return ("OK", rows)
                return ("OK", [b""])

            def close(self):
                return ("OK", [])

            def logout(self):
                return ("BYE", [])

        with mock.patch("reconflow.mailbox.imaplib.IMAP4_SSL", _BatchIMAP):
            src = ImapMailSource("imap.example.test", user="u", password="p")
            self.assertEqual(src.current_uid(), 50)
            self.assertEqual(_BatchIMAP.search_all_calls, 0)
            msgs = src.fetch_since(0)
            self.assertEqual(len(msgs), 50)
            self.assertEqual(_BatchIMAP.fetch_calls, 1)
            src.close()

    def test_nmap_top_ports_and_no_double_proxy(self):
        cfg = Config(
            scope=Scope("lab", True, (parse_pattern("*.example.test"),), allow_private=True),
            run=RunConfig(),
        )
        with tempfile.TemporaryDirectory() as tmp, mock.patch("reconflow.scope_tools.shutil.which", return_value="/usr/bin/proxychains4"):
            cmd = build_nmap(
                cfg,
                NmapOptions(target="app.example.test", ports="top-1000"),
                proxy="http://127.0.0.1:8081",
                evidence_dir=tmp,
            )
            self.assertIn("--top-ports", cmd.argv)
            self.assertIn("1000", cmd.argv)
            self.assertNotIn("-p", cmd.argv)
            self.assertNotIn("--proxies", cmd.argv)

    def test_authrunner_resume_does_not_replay_step_0(self):
        hits = {"init": 0, "captcha": 0, "login": 0}

        class _AuthApp(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                if self.path == "/init":
                    hits["init"] += 1
                    body = b'{"csrf":"csrf-xyz"}'
                    self.send_response(200)
                elif self.path == "/register":
                    hits["captcha"] += 1
                    if "solved-ok" not in raw:
                        body = b'<html><div class="g-recaptcha">solve</div></html>'
                        self.send_response(200)
                    else:
                        body = b'{"registered":true}'
                        self.send_response(200)
                elif self.path == "/login":
                    hits["login"] += 1
                    body = b'{"access_token":"tok-resumed"}'
                    self.send_response(200)
                else:
                    body = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                return

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthApp)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                profile = AuthProfile.from_dict({
                    "name": "checkpoint",
                    "register": [
                        {"name": "init", "method": "POST", "url": "/init", "expect": [200], "extract": {"csrf": r'"csrf":"([^"]+)"'}},
                        {"name": "submit", "method": "POST", "url": "/register", "content_type": "application/json",
                         "body": {"csrf": "${csrf}", "captcha": "${captcha}"}, "expect": [200], "captcha_field": "captcha"},
                    ],
                    "login": [
                        {"name": "login", "method": "POST", "url": "/login", "expect": [200],
                         "extract": {"access_token": r'"access_token":"([^"]+)"'}},
                    ],
                })
                scope = Scope("p", True, (parse_pattern("127.0.0.1"),), allow_private=True)
                store = AccountStore(root / "accounts.json")
                hitl = HitlQueue(root / "hitl.json")
                runner = AuthRunner(profile, scope, store, hitl=hitl, limiter=RateLimiter(1000.0))
                base = f"http://127.0.0.1:{srv.server_address[1]}"

                out1 = runner.register("alice", base)
                self.assertTrue(out1.captcha)
                self.assertEqual(hits["init"], 1)
                self.assertEqual(hits["captcha"], 1)

                hitl.resolve(out1.hitl_id, approved=True, answer="solved-ok")
                out2 = runner.resume(out1.hitl_id, base)
                self.assertTrue(out2.ok, out2.reason)
                # Step 0 (/init) MUST NOT be replayed on resume!
                self.assertEqual(hits["init"], 1)
                self.assertEqual(hits["captcha"], 2)
                self.assertEqual(hits["login"], 1)
                self.assertEqual(store.get("alice").token, "tok-resumed")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dashboard_cache_etag_metrics_and_503_overload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dash = serve_dashboard(
                port=0,
                sessions_root=root,
                token="tok",
                hive_url="http://127.0.0.1:9",
                max_concurrent_requests=2,
            )
            port = dash.server_address[1]
            threading.Thread(target=dash.serve_forever, daemon=True).start()
            try:
                def req(method, path, body=None, headers=None):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        c.request(method, path, body=body, headers=headers or {})
                        r = c.getresponse()
                        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
                    finally:
                        c.close()

                hdrs = {"X-Dashboard-Token": "tok", "X-Requested-With": "reconflow-dashboard", "Content-Type": "application/json"}
                csv_txt = "identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission\napi.x.test,URL,,true,true\n"
                s_up, _, _ = req("POST", "/api/sessions/upload", json.dumps({"name": "s1", "program": "S1", "csv": csv_txt}).encode(), hdrs)
                self.assertEqual(s_up, 201)

                # Sessions cache hit on 2nd call
                req("GET", "/api/sessions", headers=hdrs)
                req("GET", "/api/sessions", headers=hdrs)
                _, _, mraw = req("GET", "/api/metrics", headers=hdrs)
                metrics = json.loads(mraw)["metrics"]
                self.assertGreaterEqual(metrics["sessions_cache_hits"], 1)

                # Morning ETag -> 304 Not Modified
                s_m1, h_m1, _ = req("GET", "/api/sessions/s1/morning", headers=hdrs)
                self.assertEqual(s_m1, 200)
                etag = h_m1.get("etag")
                self.assertTrue(etag)
                s_m2, _, _ = req("GET", "/api/sessions/s1/morning", headers={**hdrs, "If-None-Match": etag})
                self.assertEqual(s_m2, 304)

                # Exhaust semaphore -> 503
                dash._concurrency.acquire()
                dash._concurrency.acquire()
                try:
                    s_503, _, _ = req("GET", "/healthz")
                    self.assertEqual(s_503, 503)
                finally:
                    dash._concurrency.release()
                    dash._concurrency.release()
            finally:
                dash.shutdown()
                dash.server_close()

    def test_mcp_oversized_content_length_and_strict_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "targets" / "s1" / "packets").mkdir(parents=True)
            body = '{"ok":1}'
            sha = hashlib.sha256(body.encode()).hexdigest()
            (root / "targets" / "s1" / "exchanges.jsonl").write_text(
                json.dumps({"id": "ex-1", "host": "a.test", "status": 200, "response_body": body, "response_sha256": sha}) + "\n",
                encoding="utf-8",
            )
            (root / "targets" / "s1" / "packets" / "p.json").write_text(
                json.dumps({"verdict": "CONFIRMED", "evidence": {"requests": [{"http_exchange_id": "ex-1", "response_excerpt": "ok", "response_sha256": sha}]}}),
                encoding="utf-8",
            )
            srv = KestrelMCPServer(root)
            out, is_err = srv.call_tool("verify_finding", {"session": "s1", "packet": "p.json", "strict": True})
            self.assertFalse(is_err)
            res = json.loads(out)
            self.assertFalse(res["overall_pass"])
            self.assertEqual(res["kestrel_check_status"], "FAIL")

            # Oversized Content-Length returns -32700 cleanly without crashing
            bad_stream = io.BytesIO(b"Content-Length: 999999999\r\n\r\n" + b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}\n')
            out_buf = io.BytesIO()
            rc = serve_stdio(root, stdin=bad_stream, stdout=out_buf)
            self.assertEqual(rc, 0)
            replies = [json.loads(line) for line in out_buf.getvalue().decode().splitlines() if line.strip()]
            self.assertEqual(replies[0]["error"]["code"], -32700)
            self.assertEqual(replies[1]["id"], 1)

    def test_ssl_context_cached(self):
        self.assertIs(get_ssl_context(True), get_ssl_context(True))
        self.assertIs(get_ssl_context(False), get_ssl_context(False))
        self.assertIsNot(get_ssl_context(True), get_ssl_context(False))
        clear_dns_cache()


if __name__ == "__main__":
    unittest.main()
