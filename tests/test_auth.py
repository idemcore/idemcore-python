"""Token env and service-account key-file auth (0.3.2)."""
import json
import os
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from idemcore import Idemcore
from idemcore.errors import AuthenticationError

TOK = "idt_" + "T" * 43
SA_KEY = "idsa_" + "S" * 43
SA_ID = "11111111-2222-4333-8444-555555555555"
SA = {"type": "idemcore_service_account", "version": 1, "service_account_id": SA_ID, "key": SA_KEY}


class _Api:
    def __init__(self, revoke_first=False):
        self.minted, self.auth, self.forms, self.revoke_first = 0, [], [], revoke_first
        api = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
                api.forms.append(form)
                if form.get("client_secret") != SA_KEY:
                    return self._send(401, {"error": "invalid_client", "error_description": "unknown service-account key"})
                api.minted += 1
                self._send(200, {"access_token": "idt_" + (str(api.minted) * 43)[:43], "expires_in": 3600})

            def do_GET(self):
                api.auth.append(self.headers.get("Authorization"))
                if api.revoke_first and len(api.auth) == 1:
                    return self._send(401, {"error": {"type": "authentication_error", "message": "token revoked"}})
                self._send(200, {"data": [{"id": "m", "object": "model", "owned_by": "idemcore"}]})

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


CLEAN = {k: v for k, v in os.environ.items() if not k.startswith("IDEMCORE_")}


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.api = _Api()

    def tearDown(self):
        self.api.close()

    def test_access_token_option_and_env(self):
        Idemcore(access_token=TOK, base_url=self.api.url).models()
        self.assertEqual(self.api.auth[-1], "Bearer " + TOK)
        for name in ("IDEMCORE_ACCESS_TOKEN", "IDEMCORE_TOKEN"):
            with mock.patch.dict(os.environ, {**CLEAN, name: TOK, "IDEMCORE_API_KEY": "ick_" + "A" * 43}, clear=True):
                c = Idemcore(base_url=self.api.url)
                c.models()
                self.assertEqual(self.api.auth[-1], "Bearer " + TOK)  # token env wins over the API key, like the CLI
                self.assertNotIn(TOK, repr(c))

    def test_service_account_exchange_reuse_and_renew(self):
        c = Idemcore(service_account_key=SA, scopes=["chat", "receipts:read"], base_url=self.api.url)
        c.models()
        c.models()
        self.assertEqual(self.api.minted, 1)
        self.assertEqual(self.api.forms[0], {"grant_type": "client_credentials", "client_id": "sa:" + SA_ID,
                                             "client_secret": SA_KEY, "scope": "chat receipts:read"})
        self.assertTrue(all(a.startswith("Bearer idt_") for a in self.api.auth))
        self.assertNotIn(SA_KEY, repr(c))
        r = _Api(revoke_first=True)
        try:
            Idemcore(service_account_key=SA, base_url=r.url).models()
            self.assertEqual(r.minted, 2)
            self.assertEqual(len(r.auth), 2)
            self.assertNotEqual(r.auth[0], r.auth[1])
        finally:
            r.close()

    def test_key_files(self):
        d = tempfile.mkdtemp()
        sa, key, bad = (os.path.join(d, n) for n in ("sa.json", "key.json", "bad.json"))
        for p, v in ((sa, SA), (key, {"type": "idemcore_api_key", "key": "ick_" + "K" * 43}), (bad, {**SA, "key": "nope"})):
            with open(p, "w") as f:
                json.dump(v, f)
        Idemcore(key_file=sa, base_url=self.api.url).models()
        self.assertEqual(self.api.minted, 1)
        with mock.patch.dict(os.environ, {**CLEAN, "IDEMCORE_CREDENTIALS_FILE": key}, clear=True):
            Idemcore(base_url=self.api.url).models()
            self.assertEqual(self.api.auth[-1], "Bearer ick_" + "K" * 43)
        with self.assertRaises(AuthenticationError):
            Idemcore(key_file=bad, base_url=self.api.url)
        with self.assertRaises(AuthenticationError):
            Idemcore(key_file=os.path.join(d, "missing.json"), base_url=self.api.url)
        with self.assertRaisesRegex(AuthenticationError, "service-account sign-in failed"):
            Idemcore(service_account_key={**SA, "key": "idsa_" + "X" * 43}, base_url=self.api.url).models()

    def test_no_credentials(self):
        with mock.patch.dict(os.environ, CLEAN, clear=True):
            with self.assertRaisesRegex(AuthenticationError, "IDEMCORE_ACCESS_TOKEN"):
                Idemcore(base_url=self.api.url).models()


if __name__ == "__main__":
    unittest.main()
