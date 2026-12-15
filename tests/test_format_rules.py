# SPDX-License-Identifier: Apache-2.0
"""R-S5: format rules of the receipt readers, one block per rule (key_id, signature text, issued_at calendar, attachments items),
log-v2 text rules and the T-7 warning. Every rule applies to r1, r2 and r6-draft; valid receipts stay accepted."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mock_api import V  # noqa: E402

from idemcore import verify as v  # noqa: E402

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name), encoding="utf-8") as f:
        return json.load(f)


def make_r1(r2):
    """An r1 receipt in the shape of the r2 base: the three renamed members under their r1 names (format only; the signature is not re-made)."""
    r = {k: x for k, x in r2.items() if k not in ("variant", "chain_check", "engine_version", "receipt_version")}
    r.update(receipt_version="r1", seed=r2["variant"], chain_note=r2["chain_check"], engine_label=r2["engine_version"])
    return r


R2 = V["receipts"]["hash_only"]
BASES = {"r1": make_r1(R2), "r2": R2, "r6-draft": fixture("r6_draft_receipt.json")}
OPT = fixture("r6_draft_receipt_optional.json")


class FormatRules(unittest.TestCase):
    def for_all(self, f):
        for ver, r in BASES.items():
            with self.subTest(version=ver):
                f(ver, r)

    def test_bases_are_valid(self):
        self.for_all(lambda ver, r: (self.assertEqual(v.check_format(r), []), self.assertEqual(v.format_warnings(r), [])))
        self.assertEqual(v.check_format(OPT), [])

    def test_key_id(self):
        bad = ["ed25519:0123456789abcde", "ed25519:0123456789abcdef0", "ed25519:0123456789ABCDEF", "ed25519:0123456789abcdeg", "rsa:0123456789abcdef",
               "0123456789abcdef", "ed25519:", "", " ed25519:0123456789abcdef", "ed25519:0123456789abcdef\n", "ED25519:0123456789abcdef",
               "ed25519-0123456789abcdef", "ed25519:0123456789abcde\u0661"]

        def f(ver, r):
            for k in bad:
                errs = v.check_format(dict(r, key_id=k))
                self.assertTrue(any(e.startswith("key_id must be") for e in errs), (ver, k, errs))
                self.assertNotIn("0123456789", " | ".join(errs), "the value is not echoed")
            self.assertEqual(v.check_format(dict(r, key_id="ed25519:0123456789abcdef")), [], ver)
            self.assertTrue(v.check_format(dict(r, key_id=7)))
        self.for_all(f)
