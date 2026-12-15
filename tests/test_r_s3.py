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
