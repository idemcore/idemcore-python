# SPDX-License-Identifier: Apache-2.0
"""r6-draft receipts (commit to a format v2 log through log_format + log_chain).

Fixtures: the public r6-draft test vectors of idemcore-verifier (as shipped in @idemcore/sdk 0.3.3),
r6_chat_vector.json (a synthetic hash_only chat receipt with its v2 log and disclosure data, signed with a
public test key) and r6_tampers.json (the tamper battery). All synthetic; no production data.
"""
from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path

from idemcore import RECEIPT_VERSIONS, verify_receipt
from idemcore import verify as v

FX = Path(__file__).parent / "fixtures"


def J(name):
    return json.loads((FX / name).read_text(encoding="utf-8"))


R = J("r6_draft_receipt.json")
RO = J("r6_draft_receipt_optional.json")
SHARE = J("r6_draft_share.json")
LOG = (FX / "r6_draft.log").read_text(encoding="utf-8")
KEY = v.TrustedKey.from_jwk(J("r6_draft_test_key.jwk.json"), "test")
KEY_OPT = v.TrustedKey.from_jwk(J("r6_draft_optional_key.jwk.json"), "test")
CHAT = J("r6_chat_vector.json")
KEY_CHAT = v.TrustedKey.from_jwk(CHAT["public_jwk"], "test")
TAMPERS = J("r6_tampers.json")["cases"]


def apply_tamper(case):
    base = R if case["base"] == "R" else RO
    r = copy.deepcopy(base)
    log = LOG
    op = case.get("op")
    if "set" in case:
        r.update(copy.deepcopy(case["set"]))
    if "del" in case:
        r.pop(case["del"], None)
    if op == "sigflip":
        r["signature"] = r["signature"][:-2] + ("AA" if not r["signature"].endswith("AA") else "BB")
    elif op == "sigtrunc":
        r["signature"] = r["signature"][:-4]
    elif op == "upper":
        r[case["field"]] = r[case["field"]].upper()
    elif op == "inc":
        r[case["field"]] += 1
    elif op == "privacyflip":
        r["privacy"] = "full" if r["privacy"] == "hash_only" else "hash_only"
    elif op == "attedit":
        r["attachments"][0]["name"] = "x.txt"
    if case.get("log") == "digest":
        log = re.sub(r"^(0 0 ).", lambda m: m.group(1) + ("f" if LOG.split("\n")[1][4] != "f" else "e"), LOG, count=1, flags=re.M)
    elif case.get("log") == "dropline":
        log = re.sub(r"^0 1 .*\n", "", LOG, count=1, flags=re.M)
    key = KEY if case["base"] == "R" else KEY_OPT
    return r, log, key


class R6Draft(unittest.TestCase):
    def test_supported_version(self):
        self.assertEqual(RECEIPT_VERSIONS, ("r1", "r2", "r6-draft"))
        self.assertEqual(v.check_format(R), [])
        self.assertEqual(v.check_format(RO), [])

    def test_vectors_l1_l2(self):
        for r, k, log in ((R, KEY, LOG), (RO, KEY_OPT, LOG), (SHARE["receipt"], KEY, SHARE["log_text"])):
            l1 = v.verify_l1(r, [k])
            self.assertTrue(l1.ok, (r["receipt_id"], l1.errors))
            l2 = v.verify_l2(r, log)
            self.assertTrue(l2.ok, (r["receipt_id"], l2.errors))
            self.assertEqual(l2.details["positions"], r["prompt_tokens"] + r["output_tokens"])
            self.assertEqual(l2.details["checked"], ["log_chain", "positions"])
        res = verify_receipt(R, keys=[KEY], log_text=LOG)
        self.assertTrue(res.ok)
        self.assertEqual(list(res.levels), ["L1", "L2"])

    def test_chat_vector_with_disclosure(self):
        r = CHAT["receipt"]
        res = verify_receipt(r, keys=[KEY_CHAT], log_text=CHAT["log_text"], messages=CHAT["messages"],
                             salt=CHAT["salt_b64u"], output_token_ids=CHAT["output_token_ids"],
                             output_text=CHAT["output_text"])
        self.assertTrue(res.ok, {k: lv.errors for k, lv in res.levels.items()})
        self.assertEqual(list(res.levels), ["L1", "L2", "disclosure"])
        self.assertEqual(v.log_digests_v2(CHAT["log_text"])["chain"], r["log_chain"])
        self.assertRegex(verify_receipt(r, log_text=CHAT["log_text"]).levels["L1"].errors[0], "unknown key_id")
        wrong = verify_receipt(r, keys=[KEY_CHAT], salt=CHAT["salt_b64u"], output_text="Red, green and blue.")
        self.assertFalse(wrong.ok)

    def test_tamper_battery_all_rejected(self):
        self.assertGreaterEqual(len(TAMPERS), 35)
        for case in TAMPERS:
            r, log, key = apply_tamper(case)
            res = verify_receipt(r, keys=[key], log_text=log)
            self.assertFalse(res.ok, case["name"])

    def test_format_rules(self):
        def has(patch, text):
            errs = v.check_format(dict(R, **patch))
            self.assertTrue(any(text in e for e in errs), (patch, errs))
        has({"log_format": "idemcore-log/r1-public"}, "log_format must be idemcore-log/v2")
        has({"log_chain": "A" * 64}, "log_chain must be 64 lowercase hex")
        has({"chain_digest": "0" * 64}, "unknown field chain_digest")
        has({"chain_check": "0" * 16}, "unknown field chain_check")
        has({"extra": 1}, "unknown field extra")
        has({"privacy": "x"}, "privacy")
        has({"prompt_tokens": 0}, "token counts")
        has({"issued_at": "2026-12-04 10:44:30"}, "issued_at")
        has({"attachments": []}, "attachments must be a non-empty list")
        has({"attachments": "x"}, "attachments must be a non-empty list")
        has({"variant": 0.5}, "variant")
        missing = {k: x for k, x in R.items() if k != "log_chain"}
        self.assertIn("missing field log_chain", v.check_format(missing))
        self.assertTrue(any("unsupported" in e for e in v.check_format(dict(R, receipt_version="r7"))))

    def test_log_v2_rules(self):
        d = v.log_digests_v2(LOG)
        self.assertEqual(d["errors"], [])
        self.assertEqual(d["chain"], R["log_chain"])
        self.assertEqual(d["claimed_chain"], d["chain"])

        def bad(text, pat):
            res = v.verify_l2(R, text)
            self.assertFalse(res.ok)
            self.assertTrue(any(re.search(pat, e) for e in res.errors), res.errors)
        bad(re.sub(r"^(0 0 ).", lambda m: m.group(1) + "f", LOG, count=1, flags=re.M), "CHAIN mismatch")
        bad(re.sub(r"^CHAIN.*\n?", "", LOG, flags=re.M), "no CHAIN line")
        bad(LOG.replace("FORMAT idemcore-log/v2\n", ""), "not a format v2 log")
        bad(LOG.replace("idemcore-log/v2", "idemcore-log/v3"), "unsupported format")
        bad(LOG.replace("\n", "\r\n"), "CRLF")
        bad(re.sub(r"^(0 1 .*)$", r"\1\n\1", LOG, count=1, flags=re.M), "duplicate position")
        bad(re.sub(r"^(0 1 .*)$", "", LOG, count=1, flags=re.M), "log_chain mismatch|CHAIN mismatch")
        bad(re.sub(r"^0 1 ", "0  1 ", LOG, count=1, flags=re.M), "canonical form")
        bad(re.sub(r"^0 1 ", "0 01 ", LOG, count=1, flags=re.M), "decimal without leading zeros")
        bad(LOG + "ALL 0123456789abcdef\n", "ALL lines are not valid")
        bad("0 0 " + "a" * 64 + " " + "b" * 64 + "\n", "not a format v2 log")
        self.assertEqual(v.parse_log_v2("FORMAT idemcore-log/v2\nCHAIN " + "0" * 64 + "\n")["errors"], [])

    def test_old_versions_keep_their_log_format(self):
        self.assertFalse(v.verify_l2(R, "0 0 1 2\nALL 0123456789abcdef\n").ok)
        V2 = J("vectors_r2.json")
        r2 = v.verify_l2(V2["receipt"], LOG)
        self.assertFalse(r2.ok)
        self.assertRegex(r2.errors[0], "format v2")


if __name__ == "__main__":
    unittest.main()


class TransitionLogTests(unittest.TestCase):
    def test_empty_line_in_the_log_keeps_l2_ok_and_adds_t1(self):
        lines = LOG.split("\n")
        with_blank = "\n".join([lines[0], ""] + lines[1:])
        clean = verify_receipt(R, keys=[KEY], log_text=LOG)
        self.assertEqual((clean.ok, clean.warnings), (True, []))
        res = verify_receipt(R, keys=[KEY], log_text=with_blank)
        self.assertTrue(res.ok)
        self.assertEqual([w.split(":")[0] for w in res.levels["L2"].warnings], ["T-1"])
        self.assertEqual([w.split(":")[0] for w in res.warnings], ["T-1"])
