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
