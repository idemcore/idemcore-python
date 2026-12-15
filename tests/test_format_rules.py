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

    def test_signature(self):
        def f(ver, r):
            s = r["signature"]
            for b in [s[:85], s + "A", s[:40], "", s[:85] + "=", s[:85] + "+", s[:85] + "/", s[:85] + " ", s[:85] + "\n", s[:85] + "\u00e9", s + "=="]:
                errs = v.check_format(dict(r, signature=b))
                self.assertTrue(any(e.startswith("signature must be") for e in errs), (ver, b, errs))
                self.assertNotIn(s[:20], " | ".join(errs), "the value is not echoed")
            self.assertTrue(v.check_format(dict(r, signature=5)))
            # the last character of 64 bytes carries 4 unused bits: another value there is the same bytes (T-6)
            r2 = dict(r, signature=s[:85] + ALPHA[ALPHA.index(s[-1]) ^ 1])
            self.assertEqual(v.check_format(r2), [], ver)
            self.assertEqual([w.split(":")[0] for w in v.format_warnings(r2)], ["T-6"], ver)
            self.assertEqual(v.format_warnings(r), [], ver)
        self.for_all(f)

    def test_signature_t6_is_given_once_and_still_verifies(self):
        keys = v.load_keys({"keys": V["keys"]})
        r = V["receipts"]["hash_only"]
        spelled = dict(r, signature=r["signature"][:85] + ALPHA[ALPHA.index(r["signature"][-1]) ^ 1])
        res = v.verify_l1(spelled, keys)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(len([w for w in res.warnings if w.startswith("T-6")]), 1)
        self.assertEqual(v.verify_l1(r, keys).warnings, [])

    def test_issued_at_calendar(self):
        bad = ["2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-01-00T00:00:00Z", "2026-02-30T00:00:00Z", "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z",
               "2100-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-06-31T00:00:00Z", "2026-09-31T00:00:00Z", "2026-11-31T00:00:00Z", "2026-01-32T00:00:00Z",
               "2026-12-04T24:00:00Z", "2026-12-04T10:60:00Z", "2026-12-04T10:00:61Z", "2026-12-04T10:00:99Z", "0000-01-01T00:00:00Z", "2026-12-04T25:00:00.5Z",
               "2026-12-04T10:00:00Z\n"]
        good = ["2024-02-29T00:00:00Z", "2000-02-29T12:00:00Z", "2026-12-31T23:59:59.999999Z", "2016-12-31T23:59:60Z", "2026-12-04T10:00:60.5Z",
                "2026-01-31T00:00:00Z", "2026-04-30T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"]

        def f(ver, r):
            for t in bad:
                errs = v.check_format(dict(r, issued_at=t))
                self.assertTrue(any(e.startswith("issued_at") for e in errs), (ver, t, errs))
            for t in good:
                self.assertEqual(v.check_format(dict(r, issued_at=t)), [], (ver, t))
            self.assertTrue(any(e.startswith("issued_at must be") for e in v.check_format(dict(r, issued_at="2026-12-04 10:00:00Z"))))
        self.for_all(f)


H64, HC64 = "a" * 64, "b" * 64


def logtext(extra="", tail=""):
    return "FORMAT idemcore-log/v2\n" + extra + f"0 0 {H64} {HC64}\nCHAIN " + v.chain_v2([(0, 0, H64, HC64)]) + "\n" + tail


class LogTextRules(unittest.TestCase):
    def test_log_v2_text_rules(self):
        self.assertEqual(v.log_digests_v2(logtext())["errors"], [])
        self.assertEqual(v.log_digests_v2(logtext("# plain printable ASCII ~ !\"#$%&'()*+,-./:;<=>?@[\\]^_{|}\n"))["errors"], [])
        cases = {
            "NUL in a comment": logtext("# a\x00b\n"), "DEL in a comment": logtext("# a\x7fb\n"), "control character in a comment": logtext("# a\x01b\n"),
            "ESC in a comment": logtext("# a\x1bb\n"), "tab in a comment": logtext("# a\tb\n"), "non-ASCII in a comment": logtext("# caf\u00e9\n"),
            "non-ASCII in a keyword line": logtext("NOTE caf\u00e9\n"), "byte order mark": "\ufeff" + logtext(), "emoji": logtext("# \U0001F600\n"),
            "lone surrogate": logtext("# \ud800\n"), "no final LF": logtext()[:-1], "CR in the middle": logtext("# a\rb\n"), "no final LF after a comment": logtext() + "# end",
        }
        for name, t in cases.items():
            with self.subTest(name):
                self.assertTrue(v.log_digests_v2(t)["errors"])
                self.assertTrue(v.parse_log_v2(t)["errors"])
        self.assertTrue(any(e.startswith("line 2: control character") for e in v.log_digests_v2(logtext("# a\x00b\n"))["errors"]))
        self.assertTrue(any(e.startswith("line 2: non-ASCII") for e in v.log_digests_v2(logtext("# caf\u00e9\n"))["errors"]))
        self.assertIn("file must end with LF", v.log_digests_v2(logtext()[:-1])["errors"])
        self.assertNotIn("file must end with LF", v.log_digests_v2("")["errors"])


class Attachments(unittest.TestCase):
    def test_items_hold_exactly_name_and_sha256(self):
        r = BASES["r6-draft"]
        item = {"name": "example.txt", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}

        def with_a(a):
            return dict(r, attachments=a)
        self.assertEqual(v.check_format(with_a([item])), [])
        self.assertEqual(v.check_format(with_a([item, {"name": "", "sha256": "0" * 64}])), [])
        self.assertEqual(v.check_format(OPT), [])
        bad = {"extra": dict(item, size=3), "missing name": {"sha256": item["sha256"]}, "missing sha256": {"name": "x"}, "name number": {"name": 5, "sha256": item["sha256"]},
               "name null": {"name": None, "sha256": item["sha256"]}, "sha256 short": {"name": "x", "sha256": "ab"},
               "sha256 uppercase": {"name": "x", "sha256": item["sha256"].upper()}, "sha256 number": {"name": "x", "sha256": 5},
               "sha256 long": {"name": "x", "sha256": item["sha256"] + "0"}, "sha256 newline": {"name": "x", "sha256": item["sha256"][:63] + "\n"}, "empty": {}}
        for name, it in bad.items():
            with self.subTest(name):
                self.assertTrue(v.check_format(with_a([it])))
        for it in (5, "x", None, [item], True):
            with self.subTest(repr(it)):
                self.assertTrue(v.check_format(with_a([it])))
        self.assertTrue(any(e.startswith("attachments[1]") for e in v.check_format(with_a([item, dict(item, size=1)]))))
        self.assertTrue(v.check_format(with_a([])))
        for ver in ("r1", "r2"):
            self.assertTrue(any(e.startswith("unknown field") for e in v.check_format(dict(BASES[ver], attachments=[item]))))


class KeySetWarnings(unittest.TestCase):
    def test_t7_empty_key_set(self):
        for empty in ({"keys": []}, []):
            ks = v.load_keys(empty)
            self.assertEqual(ks, [])
            self.assertEqual([w.split(":")[0] for w in v.key_set_warnings(ks)], ["T-7"])
            self.assertNotIn("ed25519", " ".join(v.key_set_warnings(ks)))
        good = v.load_keys({"keys": V["keys"]})
        self.assertTrue(good)
        self.assertEqual(v.key_set_warnings(good), [])
        x = V["keys"][0]["x"]
        spelled = {k: val for k, val in V["keys"][0].items() if k != "kid"}
        spelled["x"] = x[:-1] + ALPHA[ALPHA.index(x[-1]) ^ 1]
        w = v.key_set_warnings(v.load_keys({"keys": [spelled]}))
        self.assertTrue(len(w) <= 1 and all(s.startswith("T-6") for s in w))
        self.assertRaises((ValueError, KeyError, TypeError), v.load_keys, {"keys": "x"})
        self.assertRaises((ValueError, KeyError, TypeError, AttributeError), v.load_keys, {})
