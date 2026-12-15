# SPDX-License-Identifier: Apache-2.0
"""R-S3 changes (Python side): one test class per finding."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mock_api import KEY, V, MockAPI  # noqa: E402

import idemcore  # noqa: E402
from idemcore import Idemcore  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self):
        self.api = MockAPI().__enter__()
        self.c = Idemcore(KEY, base_url=self.api.url + "/v1", max_retries=1)

    def tearDown(self):
        self.api.__exit__()

    def last(self):
        return self.api.state.requests[-1]


class D1ChatScope(_Base):
    def test_403_on_chat_names_the_chat_scope(self):
        self.api.state.fail_next = [(403, "permission_error", {})]
        with self.assertRaises(idemcore.PermissionDeniedError) as cm:
            self.c.chat("hi")
        self.assertEqual(cm.exception.status, 403)
        self.assertIn("needs the chat scope", cm.exception.message)

    def test_403_on_chat_stream_names_the_chat_scope(self):
        self.api.state.fail_next = [(403, "permission_error", {})]
        with self.assertRaises(idemcore.PermissionDeniedError) as cm:
            with self.c.chat_stream("hi") as s:
                list(s)
        self.assertIn("needs the chat scope", cm.exception.message)

    def test_models_403_gets_no_hint(self):
        self.api.state.fail_next = [(403, "permission_error", {})]
        with self.assertRaises(idemcore.PermissionDeniedError) as cm:
            self.c.models()
        self.assertNotIn("scope", cm.exception.message)


class D2WholeWordScope(unittest.TestCase):
    def test_whole_token_counts_as_naming_the_scope(self):
        from idemcore.client import _with_scope_hint as h
        for m in ("forbidden (needs receipts:read)", "needs receipts:read", "receipts:read", "scope receipts:read, please", "x receipts:read; y"):
            self.assertEqual(h(m, "GET", "/v1/receipts/rcpt_x"), m, m)

    def test_a_longer_token_does_not_count(self):
        from idemcore.client import _with_scope_hint as h
        for m in ("needs receipts:read:all", "needs xreceipts:read", "receipts:read_only", "receipts:read-all", "receipts:read.v2", "receipts:readx", "audit:export"):
            self.assertIn("needs the receipts:read scope", h(m, "GET", "/v1/receipts/rcpt_x"), m)

    def test_prose_word_may_count(self):
        from idemcore.client import _with_scope_hint as h
        self.assertEqual(h("the chat endpoint is closed", "POST", "/v1/chat/completions"), "the chat endpoint is closed")
        self.assertIn("needs the chat scope", h("chatty", "POST", "/v1/chat/completions"))


class F2BadSaltIsAFailedLevel(unittest.TestCase):
    def test_salt_that_is_not_base64url_gives_a_failed_disclosure_level(self):
        from idemcore import verify_receipt
        r = V["receipts"]["hash_only"]
        res = verify_receipt(r, keys=V["keys"], messages=V["messages"], salt="!!")
        self.assertFalse(res.ok)
        self.assertTrue(res.levels["L1"].ok)
        self.assertEqual((res.levels["disclosure"].ok, res.levels["disclosure"].errors), (False, ["salt is not base64url"]))

    def test_a_good_salt_still_verifies_and_raw_bytes_are_untouched(self):
        from idemcore import verify_receipt
        import base64
        r = V["receipts"]["hash_only"]
        self.assertTrue(verify_receipt(r, keys=V["keys"], messages=V["messages"], salt=V["salt_b64u"]).ok)
        raw = base64.urlsafe_b64decode(V["salt_b64u"] + "=" * (-len(V["salt_b64u"]) % 4))
        self.assertTrue(verify_receipt(r, keys=V["keys"], messages=V["messages"], salt=raw).ok)


class F4AuditFormatPassThrough(_Base):
    def test_an_unknown_format_is_sent_without_it_and_read_as_ndjson(self):
        lines = self.c.audit_export("2026-10-01", "2026-10-02", format="csv")
        self.assertEqual(lines[0]["type"], "header")
        self.assertEqual(self.last()["body"], {"since": "2026-10-01", "until": "2026-10-02"})

    def test_json_and_ndjson_are_unchanged(self):
        self.assertEqual(self.c.audit_export(format="json")["format"], "idemcore-audit-export/r1")
        self.assertEqual(self.last()["body"], {"format": "json"})
        self.c.audit_export(format="ndjson")
        self.assertEqual(self.last()["body"], {})


class F5ChatWithoutReceipt(_Base):
    def test_an_answer_without_a_receipt_raises(self):
        from idemcore.client import _chat_result
        for data in ({"id": "x", "choices": [{"message": {"content": "t"}}]}, {"idemcore_receipt": {}}, {"idemcore_receipt": {"receipt_id": 5}}):
            with self.assertRaises(idemcore.IdemcoreError) as cm:
                _chat_result(data, [], {"idemcore-receipt-id": "rcpt_" + "a" * 24})
            self.assertEqual((cm.exception.message, cm.exception.type), ("response carried no receipt", "server_error"))

    def test_an_answer_with_a_receipt_is_unchanged(self):
        r = self.c.chat("hi")
        self.assertTrue(r.receipt_id.startswith("rcpt_"))


class F9ConnectionErrorType(unittest.TestCase):
    def test_connection_failure_has_type_connection_error(self):
        c = Idemcore(KEY, base_url="http://127.0.0.1:9/v1", max_retries=0)
        with self.assertRaises(idemcore.APIConnectionError) as cm:
            c.models()
        self.assertEqual((cm.exception.type, cm.exception.status), ("connection_error", None))

    def test_type_can_still_be_given(self):
        self.assertEqual(idemcore.APIConnectionError("x", type="t").type, "t")
        self.assertEqual(idemcore.APIConnectionError("x").type, "connection_error")


class F12ReplayBuildPassThrough(_Base):
    def test_an_unknown_build_value_is_sent(self):
        self.c.replay("rcpt_" + "a" * 24, build="other")
        self.assertEqual(self.last()["body"]["build"], "other")

    def test_known_values_and_no_build_are_unchanged(self):
        self.c.replay("rcpt_" + "a" * 24, build="alt")
        self.assertEqual(self.last()["body"]["build"], "alt")
        self.c.replay("rcpt_" + "a" * 24)
        self.assertNotIn("build", self.last()["body"])


class F10PrivateKeyMaterial(unittest.TestCase):
    def _synthetic(self):
        import base64
        b = lambda n: base64.urlsafe_b64encode(os.urandom(n)).rstrip(b"=").decode()
        return {"kty": "OKP", "crv": "Ed25519", "x": b(32)}, b(32)  # random bytes made here; not a usable key pair

    def test_a_key_object_with_a_private_component_is_refused_and_the_error_has_no_key_material(self):
        from idemcore import verify as v
        pub, d = self._synthetic()
        for member in ("d", "p", "q", "dp", "dq", "qi", "oth", "k"):
            jwk = dict(pub, **{member: d})
            for call in (lambda: v.TrustedKey.from_jwk(jwk), lambda: v.load_keys(jwk), lambda: v.load_keys([jwk]), lambda: v.load_keys({"keys": [jwk]})):
                with self.assertRaises(ValueError) as cm:
                    call()
                self.assertIn("private component", str(cm.exception))
                self.assertNotIn(d, str(cm.exception))
                self.assertNotIn(pub["x"], str(cm.exception))

    def test_verify_receipt_with_such_a_key_raises(self):
        from idemcore import verify_receipt
        pub, d = self._synthetic()
        with self.assertRaises(ValueError):
            verify_receipt(V["receipts"]["hash_only"], keys=[dict(pub, d=d)])

    def test_public_keys_still_load(self):
        from idemcore import verify as v
        self.assertEqual(len(v.load_keys(V["keys"])), len(V["keys"]))
