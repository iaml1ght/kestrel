"""OOB: zbase32, Interactsh registration/decryption, local listener correlation."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from reconflow.oob import (
    InteractshClient,
    LocalOobListener,
    OobCorrelator,
    OobError,
    new_token,
    zbase32_decode,
    zbase32_encode,
)


class Zbase32Tests(unittest.TestCase):
    def test_roundtrip(self):
        for size in (1, 2, 5, 8, 13):
            raw = os.urandom(size)
            self.assertEqual(zbase32_decode(zbase32_encode(raw)), raw)

    def test_alphabet_and_token(self):
        token = new_token()
        self.assertTrue(token.startswith("kestrel"))
        self.assertTrue(all(ch in "abcdefghijklmnopqrstuvwxyz0123456789" for ch in token))


STATE: dict[str, object] = {}


class _FakeInteractsh(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/register":
            STATE["registration"] = body
            self._json(200, {"message": "registration successful"})
            return
        if self.path == "/deregister":
            self._json(200, {"message": "deregistered"})
            return
        self._json(404, {"error": "no"})

    def do_GET(self) -> None:
        if not self.path.startswith("/poll"):
            self._json(404, {"error": "no"})
            return
        token = str(STATE.get("token", ""))
        if not token:
            self._json(200, {"data": []})
            return
        registration = STATE["registration"]
        assert isinstance(registration, dict)
        pem = base64.b64decode(registration["public-key"])
        der = b"".join(line for line in pem.splitlines() if not line.startswith(b"-----"))
        public_key = serialization.load_der_public_key(base64.b64decode(der))
        aes_key = os.urandom(32)
        iv = os.urandom(16)
        event = {"protocol": "http", "full-id": token + "." + str(registration["correlation-id"]), "raw-request": "GET / HTTP/1.1"}
        ciphertext = Cipher(algorithms.AES(aes_key), modes.CTR(iv)).encryptor().update(json.dumps(event).encode())
        wrapped = public_key.encrypt(aes_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        self._json(200, {"aes_key": base64.b64encode(wrapped).decode(), "data": [base64.b64encode(iv + ciphertext).decode()]})
        STATE["token"] = ""

    def log_message(self, *args: object) -> None:
        return


class InteractshTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FakeInteractsh)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        STATE.clear()

    def test_register_poll_decrypt(self):
        client = InteractshClient(f"http://127.0.0.1:{self.port}")
        client.register()
        registration = STATE["registration"]
        self.assertIn("public-key", registration)
        self.assertEqual(registration["correlation-id"], client.correlation_id)
        token = new_token()
        STATE["token"] = token
        events = client.poll()
        self.assertEqual(len(events), 1)
        self.assertIn(token, events[0]["full-id"])
        self.assertEqual(events[0]["source"], "interactsh")
        self.assertIn(token, client.payload(token))

    def test_state_roundtrip_keeps_registration(self):
        client = InteractshClient(f"http://127.0.0.1:{self.port}")
        client.register()
        token = new_token()
        with tempfile.TemporaryDirectory() as raw:
            path = os.path.join(raw, "oob-state.json")
            client.save_state(path, token=token)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            loaded, saved_token = InteractshClient.load_state(path)
            self.assertEqual(saved_token, token)
            self.assertEqual(loaded.secret, client.secret)
            self.assertEqual(loaded.correlation_id, client.correlation_id)
            STATE["token"] = token
            events = loaded.poll()
            self.assertEqual(len(events), 1)
            self.assertIn(token, events[0]["full-id"])
            loaded.close(deregister=False)
        client.close(deregister=False)

    def test_world_readable_state_refused(self):
        client = InteractshClient(f"http://127.0.0.1:{self.port}")
        with tempfile.TemporaryDirectory() as raw:
            path = os.path.join(raw, "state.json")
            client.save_state(path, token="tok")
            os.chmod(path, 0o644)
            with self.assertRaises(OobError):
                InteractshClient.load_state(path)

    def test_plaintext_remote_refused(self):
        with self.assertRaises(Exception):
            InteractshClient("http://oast.pro")


class ListenerTests(unittest.TestCase):
    def test_listener_records_and_redacts(self):
        with LocalOobListener() as listener:
            token = new_token()
            request = Request(listener.url + "/" + token, method="POST", data=b"hello", headers={"Authorization": "Bearer secret"})
            with urlopen(request, timeout=5) as response:
                self.assertEqual(response.status, 200)
            event = listener.wait_for(token, timeout=2)
            self.assertIsNotNone(event)
            self.assertEqual(event["headers"]["Authorization"], "[REDACTED]")
            self.assertEqual(event["body"], "hello")
            correlator = OobCorrelator([listener])
            correlator.register_token(token)
            hits = correlator.wait_for(token, timeout=1, interval=0.05)
            self.assertEqual(len(hits), 1)
            self.assertEqual(correlator.poll_once(), [])

    def test_correlator_payload_uses_listener(self):
        with LocalOobListener() as listener:
            correlator = OobCorrelator([listener])
            token = correlator.register_token()
            self.assertIn(token, correlator.payload(token))


if __name__ == "__main__":
    unittest.main()
