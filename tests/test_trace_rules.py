# SPDX-License-Identifier: Apache-2.0
"""R-S5: trace rules of the SDK reader: T-2 (an integer above 2^53 - 1 in a trace: warning now, reject from 1.0.0) and the signature alg."""
import copy
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mock_api import KEY, MockAPI  # noqa: E402

from idemcore import Idemcore  # noqa: E402
from idemcore import trace as T  # noqa: E402


class TraceRules(unittest.TestCase):
    def setUp(self):
        self.api = MockAPI().__enter__()
        self.c = Idemcore(KEY, base_url=self.api.url + "/v1", max_retries=1)
        s = T.Session(self.c, meta={"task": "r-s5"})
        s.note("first", {"n": 1})
        s.note("second", {"n": 2})
        self.key = T.generate_signing_key()
        self.t = s.finish(sign_with=self.key)

    def tearDown(self):
        self.api.__exit__()

    def big(self, f=lambda x: None):
        x = copy.deepcopy(self.t)
        x["steps"][0]["index"] = 9007199254740992
        f(x)
        return x

    def test_t2_warns_instead_of_rejecting(self):
        ok = T.verify_trace(self.t, check_receipts=False)
        self.assertTrue(ok.ok)
        self.assertFalse(any(w.startswith("T-2") for w in ok.warnings))
        v = T.verify_trace(self.big(), check_receipts=False)
        self.assertTrue(v.ok, v.errors)
        self.assertEqual(v.errors, [])
        self.assertTrue(v.warnings[0].startswith("T-2:"), v.warnings)
        self.assertTrue(v.warnings[0].endswith("(rejected from 1.0.0)"))
        # exactly 2^53 - 1 is inside the limit: its failed hash link stays a rejection (no T-2)
        edge = copy.deepcopy(self.t)
        edge["steps"][0]["index"] = 9007199254740991
        e = T.verify_trace(edge, check_receipts=False)
        self.assertFalse(e.ok)
        self.assertFalse(any(w.startswith("T-2") for w in e.warnings))
        far = copy.deepcopy(self.t)
        far["steps"][1]["index"] = 10 ** 30
        self.assertTrue(T.verify_trace(far, check_receipts=False).ok)

    def test_t2_does_not_hide_other_failures(self):
        def tamper(x):
            x["steps"][1]["body"]["data_json"] = '{"n":99}'
        self.assertFalse(T.verify_trace(self.big(tamper), check_receipts=False).ok)

        def badsig(x):
            x["signatures"][0]["signature"] = x["signatures"][0]["signature"][:40] + "A" * 46
        bs = T.verify_trace(self.big(badsig), check_receipts=False)
        self.assertFalse(bs.ok)
        self.assertTrue(any(e.startswith("signature ") for e in bs.errors))
        other = T.generate_signing_key()
        self.assertFalse(T.verify_trace(self.big(), check_receipts=False, trusted_signers=[other["kid"]]).ok)
        self.assertTrue(T.verify_trace(self.big(), check_receipts=False, trusted_signers=[self.key["kid"]]).ok)
        plain = copy.deepcopy(self.t)
        plain["steps"][0]["hash"] = "0" * 64
        self.assertFalse(T.verify_trace(plain, check_receipts=False).ok)

    def test_signature_alg_only_ed25519(self):
        self.assertTrue(T.verify_trace(self.t, check_receipts=False, trusted_signers=[self.key["kid"]]).ok)
        for alg in ("RS256", "ed25519", "ES256", "", None, 5, "missing"):
            with self.subTest(alg=alg):
                x = copy.deepcopy(self.t)
                if alg == "missing":
                    del x["signatures"][0]["alg"]
                else:
                    x["signatures"][0]["alg"] = alg
                v = T.verify_trace(x, check_receipts=False)
                self.assertFalse(v.ok)
                self.assertTrue(any("alg must be Ed25519" in e for e in v.errors))
                self.assertEqual(v.signers, [])
