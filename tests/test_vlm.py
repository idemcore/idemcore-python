# SPDX-License-Identifier: Apache-2.0
"""Vision and OCR (multimodal) support: content part lists in message typing and at runtime, and offline L1
verification of a real image receipt from the vision model (with its optional SHA-256 commitment fields)."""
from __future__ import annotations

import copy
import json
import typing
import unittest
from pathlib import Path

from idemcore import verify_receipt
from idemcore import verify as v
from idemcore._types import Message

FX = Path(__file__).parent / "fixtures"
VLM = json.loads((FX / "vlm_image_receipt.json").read_text())
COMMITMENTS = ("input_commitment_sha256", "output_commitment_sha256", "output_tokens_sha256")


class MultimodalTyping(unittest.TestCase):
    def test_message_content_accepts_text_and_part_lists(self):
        hints = typing.get_type_hints(Message)
        text: Message = {"role": "user", "content": "hello"}
        parts: Message = {"role": "user", "content": [
            {"type": "text", "text": "Read the text in this image."},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}},
        ]}
        self.assertEqual(text["content"], "hello")
        self.assertIsInstance(parts["content"], list)
        args = typing.get_args(hints["content"])
        self.assertIn(str, args)
        self.assertEqual(len(args), 2)

    def test_client_passes_part_lists_through(self):
        from idemcore.client import _messages
        parts = [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}]}]
        self.assertEqual(_messages(parts), parts)


class VlmReceipt(unittest.TestCase):
    def test_real_image_receipt_verifies_offline_at_l1(self):
        for k in COMMITMENTS:
            self.assertRegex(VLM[k], r"^[0-9a-f]{64}$")
        self.assertEqual(VLM["receipt_version"], "r6-draft")
        self.assertEqual(len(VLM["attachments"]), 1)
        self.assertEqual(v.check_format(VLM), [])
        res = verify_receipt(VLM)
        self.assertTrue(res.ok, res)

    def test_each_commitment_is_optional(self):
        for k in COMMITMENTS:
            r = {kk: vv for kk, vv in VLM.items() if kk == k or kk not in COMMITMENTS}
            self.assertEqual(v.check_format(r), [], k)
        r = {kk: vv for kk, vv in VLM.items() if kk not in COMMITMENTS}
        self.assertEqual(v.check_format(r), [])

    def test_bad_commitment_values_are_rejected(self):
        h = VLM["input_commitment_sha256"]
        for k in COMMITMENTS:
            for bad in ("abc", h.upper(), h + "0", h[1:], "g" * 64):
                self.assertIn(f"{k} must be 64 lowercase hex", v.check_format(dict(VLM, **{k: bad})), (k, bad))
            for bad in (5, None, True, [h]):
                self.assertIn(f"field {k} must be str", v.check_format(dict(VLM, **{k: bad})), (k, bad))

    def test_unknown_fields_still_rejected(self):
        self.assertIn("unknown field input_commitment_sha512", v.check_format(dict(VLM, input_commitment_sha512=VLM["input_commitment_sha256"])))
        self.assertIn("unknown field extra_field", v.check_format(dict(VLM, extra_field="x")))

    def test_changed_commitment_fails_signature(self):
        h = VLM["output_tokens_sha256"]
        t = dict(VLM, output_tokens_sha256=("1" if h[0] == "0" else "0") + h[1:])
        res = verify_receipt(t)
        self.assertFalse(res.ok)
        self.assertEqual(res.levels["L1"].errors, ["signature does not verify"])

    def test_image_attachment_metadata_is_strict(self):
        a = VLM["attachments"][0]
        def with_a(x):
            return v.check_format(dict(VLM, attachments=[x]))
        self.assertEqual(with_a({"name": a["name"], "sha256": a["sha256"]}), [])
        for bad in (dict(a, size=1), dict(a, sha256="ab"), dict(a, id="att_xyz"), dict(a, bytes=0), dict(a, width=1.5),
                    dict(a, mime="application/pdf"), dict(a, uploaded_at="yesterday"), {"sha256": a["sha256"]}):
            self.assertTrue(with_a(bad), bad)

    def test_text_receipts_still_verify(self):
        base = json.loads((FX / "r6_draft_receipt.json").read_text())
        r = base.get("receipt", base)
        self.assertEqual(v.check_format(r), [])


if __name__ == "__main__":
    unittest.main()
