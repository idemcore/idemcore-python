# SPDX-License-Identifier: Apache-2.0
"""Transition profile T-1 to T-7: accepted now with a warning that names the id (rejected from 1.0.0)."""
import unittest

from mock_api import V
from idemcore import verify as v
from idemcore import verify_receipt

ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
H64, HC64 = "a" * 64, "b" * 64
R = V["receipts"]["hash_only"]


def ids(w):
    return [x.split(":")[0] for x in w]


def flip_last(s):
    return s[:-1] + ALPHA[ALPHA.index(s[-1]) ^ 1]


def v2text(extra="", pi=0):
    return ("FORMAT idemcore-log/v2\n" + extra + f"{pi} 0 {H64} {HC64}\nCHAIN " + v.chain_v2([(pi, 0, H64, HC64)]) + "\n")


class TransitionTests(unittest.TestCase):
    def test_t1_empty_line(self):
        clean = v.log_digests_v2(v2text())
        self.assertEqual((clean["errors"], clean["warnings"]), ([], []))
        d = v.log_digests_v2(v2text("\n"))
        self.assertEqual(d["errors"], [])
        self.assertEqual(ids(d["warnings"]), ["T-1"])
        self.assertEqual(ids(v.log_digests_v2(v2text() + "\n")["warnings"]), ["T-1"])
        self.assertEqual(ids(v.log_digests_v2(v2text("\n\n"))["warnings"]), ["T-1", "T-1"])
        self.assertEqual(v.parse_log_v2("# c\n")["warnings"], [])

    def test_t2_index_above_safe_range(self):
        self.assertEqual(v.log_digests_v2(v2text("", 2 ** 53 - 1))["warnings"], [])
        d = v.log_digests_v2(v2text("", 2 ** 53))
        self.assertEqual(d["errors"], [])
        self.assertEqual(ids(d["warnings"]), ["T-2"])

    def test_t3_text(self):
        w = v.receipt_text_warnings
        self.assertEqual(w('{"a":1,"b":[1,2,{"c":-3}],"d":"x","e":null,"f":true}'), [])
        self.assertEqual(ids(w('{"a":1,"a":2}')), ["T-3"])
        self.assertEqual(ids(w('{"a":1,"a":2,"a":3}')), ["T-3", "T-3"])
        self.assertEqual(ids(w('{"x":20.0,"y":2e1,"z":-0.5,"w":1E+2}')), ["T-3"] * 4)
        self.assertEqual(w('{"o":{"k":1},"p":{"k":2}}'), [])
        self.assertEqual(ids(w('{"o":{"k":1,"k":2}}')), ["T-3"])
        self.assertEqual(ids(w('[{"a":1,"a":1.5}]')), ["T-3", "T-3"])
        for bad in ["", "{", '{"a":}', '{"a":1,}', "NaN", '{"a":1} x', '{"a" 1}', '"abc']:
            with self.assertRaises(ValueError, msg=bad):
                w(bad)

    def test_t3_whole_float_in_parsed_receipt(self):
        r = dict(R, prompt_tokens=float(R["prompt_tokens"]))
        self.assertEqual(v.check_format(r), [])
        self.assertEqual(v.signing_payload(r), v.signing_payload(R), "20.0 signs as 20")
        self.assertEqual(ids(v.format_warnings(r)), ["T-3"])
        self.assertEqual(ids(verify_receipt(r, keys=V["keys"]).warnings), ["T-3"])
        self.assertTrue(verify_receipt(r, keys=V["keys"]).ok)
        self.assertNotEqual(v.check_format(dict(R, prompt_tokens=1.5)), [], "a non-whole number is still rejected")

    def test_t4_t5_format(self):
        self.assertEqual(v.format_warnings(R), [])
        for patch, tid in [({"model_id": ""}, "T-4"), ({"receipt_id": ""}, "T-4"), ({"engine_build": ""}, "T-4"), ({"variant": -1}, "T-5")]:
            m = dict(R, **patch)
            res = verify_receipt(m, check_signature=False)
            self.assertTrue(res.levels["format"].ok, patch)
            self.assertEqual(ids(res.warnings), [tid], patch)
            self.assertEqual(ids(v.verify_l1(m, V["keys"]).warnings), [tid], patch)
        self.assertEqual(ids(v.format_warnings(dict(R, model_id="", variant=-2))), ["T-4", "T-5"])

    def test_t6_non_canonical_base64url(self):
        self.assertEqual(v.verify_l1(R, V["keys"]).warnings, [])
        s = dict(R, signature=flip_last(R["signature"]))
        res = verify_receipt(s, keys=V["keys"])
        self.assertTrue(res.ok)
        self.assertEqual(ids(res.warnings), ["T-6"])
        jwk = V["keys"][0]
        k2 = dict(jwk, x=flip_last(jwk["x"]))
        self.assertEqual(v.TrustedKey.from_jwk(k2, "t").key_id, v.TrustedKey.from_jwk(jwk, "t").key_id)
        res2 = verify_receipt(R, keys=[k2])
        self.assertTrue(res2.ok)
        self.assertEqual(ids(res2.warnings), ["T-6"])
        self.assertEqual(ids(verify_receipt(s, keys=[k2]).warnings), ["T-6", "T-6"])

    def test_kid_absent_or_matching(self):
        no_kid = {k: x for k, x in V["keys"][0].items() if k != "kid"}
        self.assertEqual(v.TrustedKey.from_jwk(no_kid, "t").key_id, v.TrustedKey.from_jwk(V["keys"][0], "t").key_id)
        for bad in ["", "ed25519:0000000000000000", None]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                v.TrustedKey.from_jwk(dict(V["keys"][0], kid=bad), "t")

    def test_t7_empty_key_set(self):
        for keys in ([], {"keys": []}):
            res = verify_receipt(R, keys=keys)
            self.assertFalse(res.ok)
            self.assertEqual(ids(res.warnings), ["T-7"])
            self.assertIn("unknown key_id", res.levels["L1"].errors[0])
        self.assertEqual(v.verify_l1(R, V["keys"]).warnings, [])


if __name__ == "__main__":
    unittest.main()
