# SPDX-License-Identifier: Apache-2.0
"""Local (offline) verification of Idemcore receipts, formats r1, r2 and r6-draft.

r2 renames three r1 fields (one of them ``seed``→``variant``); the signing domain and
algorithm are unchanged. Verifiers accept both formats. r6-draft (current production
chat receipts) commits to a format v2 log through ``log_format`` + ``log_chain`` instead of
``chain_digest`` + the 16-hex chain check; signing is identical. The r6-draft rules match
``@idemcore/sdk`` 0.3.3 and the open verifier (``idemcore-verifier``, ``receipt_r6.py``).

Levels:

* ``L1``: receipt format and Ed25519 signature against a trusted key set.
  Uses the ``cryptography`` package for Ed25519.
* ``L2``: the receipt's ``chain_digest`` (SHA-256) recomputed from the answer's public
  token log (``GET /v1/receipts/{id}/log``), and the position count checked. Standard
  library only. For r6-draft receipts, L2 parses the format v2 log
  (``FORMAT idemcore-log/v2``), recomputes its CHAIN and compares it with ``log_chain``.
* ``disclosure``: the prompt, output token ids and displayed text checked against the
  salted commitments in the receipt.

L3 (re-running the answer on an independent build) is a server operation:
see :meth:`idemcore.Idemcore.replay`.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import struct
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Union, Tuple

__all__ = [
    "DEFAULT_TRUSTED_KEYS", "TrustedKey", "LevelResult", "VerificationResult",
    "RECEIPT_VERSION", "RECEIPT_VERSIONS", "chain_check_field", "receipt_field",
    "canonical_json", "check_format", "verify_l1", "verify_l2", "verify_disclosure",
    "verify_receipt", "parse_public_log", "log_digests", "load_keys",
    "R6_DRAFT", "LOG_V2", "parse_log_v2", "chain_v2", "log_digests_v2",
    "format_warnings", "receipt_text_warnings", "key_set_warnings",
]

#: Idemcore receipt-signing public keys (public halves only), bundled so receipts
#: verify offline. The live set is published at ``GET /v1/keys``.
DEFAULT_TRUSTED_KEYS: List[Dict[str, str]] = [
    {"kty": "OKP", "crv": "Ed25519", "x": "AdQX-eipjpmqi4GDvqYHIep2Vb7l5Vas4xncNN453OY",
     "kid": "ed25519:2fab59995ac55e4f"},
]

RECEIPT_VERSION = "r2"
RECEIPT_VERSIONS = ("r1", "r2", "r6-draft")
#: r6-draft: DRAFT receipt format whose log commitment is ``log_chain`` over a format v2 log.
R6_DRAFT = "r6-draft"
LOG_V2 = "idemcore-log/v2"
SIG_DOMAIN = b"idemcore-receipt/r1\n"
CHAIN_DOMAIN = b"idemcore/chain/r1\x00"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEXF = re.compile(r"^[0-9a-fA-F]{1,16}$")
_ISSUED = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$")
_KEY_ID = re.compile(r"ed25519:[0-9a-f]{16}")
_ISSUED_PARTS = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d{1,6})?Z", re.ASCII)
_SIGNATURE = re.compile(r"[A-Za-z0-9_-]{86}")  # Ed25519 signature: 64 bytes, base64url without padding
_COMMON = {
    "receipt_version": str, "receipt_id": str, "issued_at": str, "tenant_id": str,
    "model_id": str, "weights_hash": str, "engine_build": str,
    "privacy": str, "prompt_hash": str, "params_hash": str, "decoding": str,
    "prompt_tokens": int, "output_tokens": int, "output_token_hash": str,
    "chain_digest": str, "log_ref": str, "key_id": str, "signature": str,
}
_REQUIRED_R2 = dict(_COMMON, variant=int, chain_check=str, engine_version=str)
_REQUIRED_R1 = dict(_COMMON, seed=int)
#: r1 receipts carry two more string fields under their earlier names (the r2
#: ``chain_check`` and ``engine_version``); they are bound by the signature.
_R1_LEGACY_COUNT = 2
#: input_commitment_sha256, output_commitment_sha256 and output_tokens_sha256: optional SHA-256
#: commitments on multimodal (vision and OCR) receipts.
_OPTIONAL = {"finish_reason": str, "request_id": str, "output_text_hash": str,
             "input_commitment_sha256": str, "output_commitment_sha256": str, "output_tokens_sha256": str}
_COMMITMENTS = ("input_commitment_sha256", "output_commitment_sha256", "output_tokens_sha256")
_HASH_FIELDS = ("weights_hash", "prompt_hash", "params_hash", "output_token_hash", "chain_digest")
# r6-draft (the draft rules are all in this block): no chain_digest / chain_check; adds log_format and log_chain.
_REQUIRED_R6 = dict({k: v for k, v in _COMMON.items() if k != "chain_digest"},
                    variant=int, engine_version=str, log_format=str, log_chain=str)
_HASH_FIELDS_R6 = ("weights_hash", "prompt_hash", "params_hash", "output_token_hash", "log_chain")
_OPTIONAL_LISTS = ("attachments",)  # r6-draft only: a non-empty list when present
#: r6-draft attachment entries: name and sha256, plus the image metadata the API signs with vision and OCR receipts.
_ATTACHMENT_META = ("id", "bytes", "mime", "width", "height", "uploaded_at", "exif")
_ATT_MIMES = ("image/jpeg", "image/png", "image/webp", "image/heic", "image/heif")
_SAFE_INT = 2 ** 53 - 1


def _r1_legacy(r: Mapping[str, Any]) -> List[str]:
    known = set(_REQUIRED_R1) | set(_OPTIONAL)
    return sorted(k for k in r if k not in known)


def chain_check_field(r: Mapping[str, Any]) -> str:
    """Name of the 16-hex chain check field for this receipt's version
    (``chain_check`` in r2; its earlier name in r1)."""
    if r.get("receipt_version") in ("r2", R6_DRAFT):
        return "chain_check"
    for k in _r1_legacy(r):
        if isinstance(r.get(k), str) and _HEX16.match(r[k]):
            return k
    return "chain_check"


def receipt_field(r: Mapping[str, Any], name: str) -> Any:
    """Value of an r2 field name, also for r1 receipts (``variant``, ``chain_check``,
    ``engine_version`` are read from their earlier r1 names)."""
    if name in r or r.get("receipt_version") != "r1":
        return r.get(name)
    if name == "variant":
        return r.get("seed")
    if name == "chain_check":
        k = chain_check_field(r)
        return r.get(k)
    if name == "engine_version":
        rest = [k for k in _r1_legacy(r) if k != chain_check_field(r)]
        return r.get(rest[0]) if len(rest) == 1 else None
    return None


# ------------------------------------------------------------------ encoding helpers
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_decode(s: str) -> bytes:
    if not isinstance(s, str) or not re.match(r"^[A-Za-z0-9_-]*$", s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _calendar_ok(ts: str) -> bool:
    """Calendar check of issued_at (shape already checked): a real date, hour 0-23, minute 0-59, second 0-60 (a leap second stays valid)."""
    m = _ISSUED_PARTS.fullmatch(ts)
    if not m:
        return False
    y, mo, d, h, mi, s = (int(x) for x in m.groups())
    try:
        datetime.date(y, mo, d)
    except ValueError:
        return False
    return h <= 23 and mi <= 59 and s <= 60


def _check_canonical(v: Any, path: str = "$") -> None:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return
    if isinstance(v, int):
        if not -_SAFE_INT <= v <= _SAFE_INT:
            raise ValueError(f"{path}: whole number outside the safe range")
        return
    if isinstance(v, float):
        raise ValueError(f"{path}: only whole numbers are allowed")
    if isinstance(v, (list, tuple)):
        for i, x in enumerate(v):
            _check_canonical(x, f"{path}[{i}]")
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise ValueError(f"{path}: object keys must be strings")
            _check_canonical(x, f"{path}.{k}")
        return
    raise ValueError(f"{path}: unsupported type {type(v).__name__}")


def canonical_json(obj: Any) -> bytes:
    """Canonical JSON (receipts r1/r2): keys sorted by code point, no whitespace,
    UTF-8 with non-ASCII literal, whole numbers only."""
    _check_canonical(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def tagged_hash(tag: str, *parts: bytes) -> str:
    h = hashlib.sha256(f"idemcore/{tag}/r1".encode() + b"\x00")
    for p in parts:
        h.update(struct.pack("<Q", len(p)))
        h.update(p)
    return h.hexdigest()


_WS = re.compile("[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+")


def normalize_text(text: str) -> str:
    """Displayed-text normalisation: NFC, every whitespace run becomes one space, trimmed."""
    s = _WS.sub(" ", unicodedata.normalize("NFC", text))
    if s.startswith(" "):
        s = s[1:]
    if s.endswith(" "):
        s = s[:-1]
    return s


def prompt_hash(messages: Sequence[Mapping[str, Any]], salt: bytes) -> str:
    return tagged_hash("prompt", salt, canonical_json(list(messages)))


def token_hash(ids: Sequence[int], salt: bytes) -> str:
    for i, t in enumerate(ids):
        if not isinstance(t, int) or isinstance(t, bool) or not 0 <= t <= 0xFFFFFFFF:
            raise ValueError(f"token id out of range at {i}")
    return tagged_hash("tokens", salt, struct.pack(f"<{len(ids)}I", *ids))


def text_hash(text: str, salt: bytes) -> str:
    return tagged_hash("text", salt, normalize_text(text).encode("utf-8"))


# ------------------------------------------------------------------ public token log
@dataclass(frozen=True)
class LogLine:
    pi: int
    j: int
    h: int
    hc: int


def parse_public_log(text: str):
    """Parse a public token log (``idemcore-log/r1-public``: ``pi j h hc`` per line, and
    an optional 16-hex ``ALL`` line). Returns ``(lines, all_value_or_None)``. Format v2
    logs (``FORMAT idemcore-log/v2``) are parsed by :func:`parse_log_v2`."""
    lines: List[LogLine] = []
    all_v: Optional[str] = None
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        f = s.split()
        if f[0] == "FORMAT":
            raise ValueError("format v2 log: this receipt format commits to the earlier log format; "
                             "format v2 logs go with r6-draft receipts")
        if f[0] == "ALL":
            if len(f) != 2 or not _HEXF.match(f[1]):
                raise ValueError(f"log line {n}: malformed ALL line")
            all_v = f[1].lower()
            continue
        if not (f[0].isdigit() and f[0].isascii()):
            continue  # reserved keyword lines
        if len(f) != 4:
            raise ValueError(f"log line {n}: not a public log line (expected 4 fields: pi j h hc)")
        if not (f[1].isdigit() and f[1].isascii() and _HEXF.match(f[2]) and _HEXF.match(f[3])):
            raise ValueError(f"log line {n}: malformed field")
        ln = LogLine(int(f[0]), int(f[1]), int(f[2], 16), int(f[3], 16))
        if ln.pi >= 2 ** 64 or ln.j >= 2 ** 64:
            raise ValueError(f"log line {n}: index out of range")
        lines.append(ln)
    return lines, all_v


def chain_digest(lines: Iterable[LogLine]) -> str:
    c = hashlib.sha256(CHAIN_DOMAIN).digest()
    for ln in lines:
        c = hashlib.sha256(c + struct.pack("<QQQQ", ln.pi, ln.j, ln.h, ln.hc)).digest()
    return c.hex()


def log_digests(text: str) -> Dict[str, Any]:
    lines, all_v = parse_public_log(text)
    return {"positions": len(lines), "chain_digest": chain_digest(lines), "all_line": all_v}


# ---- Log format v2 (idemcore-log/v2), as specified by the open verifier (SPEC.md in idemcore-verifier)
_DEC = re.compile(r"^(0|[1-9][0-9]*)$")


def parse_log_v2(text: str) -> Dict[str, Any]:
    """Parse a single-stream format v2 log. Mirrors the open verifier and ``@idemcore/sdk``:
    canonical lines, one FORMAT line first, one CHAIN line, no duplicate ``(pi, j)``.
    Returns ``{"lines": [(pi, j, h, hc), ...], "chain": str|None, "errors": [...], "warnings": [...]}``;
    warnings are transition-profile notes (T-1, T-2), each starting with its id."""
    errors: List[str] = []
    warnings: List[str] = []
    lines: List[tuple] = []
    seen = set()
    chain: Optional[str] = None
    fmt = False
    parts = text.split("\n")
    # Text rules (characters of the file): ASCII only, no control character (NUL, DEL, other), CR only as part of a CRLF end (reported below), and a final LF.
    if text and not text.endswith("\n"):
        errors.append("file must end with LF")
    for i, raw in enumerate(parts):
        n = i + 1
        ctl = hi = cr = False
        for k, ch in enumerate(raw):
            c = ord(ch)
            if c == 13:
                if k != len(raw) - 1:
                    cr = True
            elif c < 0x20 or c == 0x7F:
                ctl = True
            elif c > 0x7F:
                hi = True
        if ctl:
            errors.append(f"line {n}: control character (NUL, DEL or other non-printable)")
        if hi:
            errors.append(f"line {n}: non-ASCII character")
        if cr:
            errors.append(f"line {n}: CR inside the line (lines end in LF)")
        if ctl or hi or cr:
            continue  # no further diagnostics on a line that breaks the text rules (the SDKs then give the same list)
        if raw.endswith("\r"):
            errors.append(f"line {n}: CRLF line ending (lines end in LF)")
            raw = raw[:-1]
        # Transition profile T-1: an empty line is accepted with a warning (the empty piece after the final LF is not a line).
        if raw == "" and i < len(parts) - 1:
            warnings.append(f"T-1: line {n} is empty (empty lines are rejected from 1.0.0)")
        if raw == "" or raw.startswith("#"):
            continue
        if raw != raw.strip() or "  " in raw or "\t" in raw:
            errors.append(f"line {n}: not in canonical form (single spaces, no leading/trailing space)")
        f = raw.split()
        if not f:  # whitespace-only line (already reported as not canonical)
            if not fmt and not lines:
                errors.append("not a format v2 log (no 'FORMAT idemcore-log/v2' line)")
                fmt = True
            continue
        if f[0] == "FORMAT":
            if fmt:
                errors.append(f"line {n}: second FORMAT line")
            elif lines:
                errors.append(f"line {n}: FORMAT line after position lines")
            elif len(f) != 2 or f[1] != LOG_V2:
                errors.append(f"line {n}: unsupported format {' '.join(f[1:])}")
            fmt = True
            continue
        if not fmt and not lines:
            errors.append("not a format v2 log (no 'FORMAT idemcore-log/v2' line)")
            fmt = True
        if f[0] == "CHAIN":
            if chain is not None:
                errors.append(f"line {n}: second CHAIN line")
            elif len(f) != 2 or not _HEX64.match(f[1]):
                errors.append(f"line {n}: malformed CHAIN line")
            else:
                chain = f[1]
            continue
        if f[0] in ("ALL", "SEAL"):
            errors.append(f"line {n}: {f[0]} lines are not valid in a format v2 log")
            continue
        if not ("0" <= f[0][0] <= "9"):
            continue  # reserved keyword line
        if chain is not None:
            errors.append(f"line {n}: position line after CHAIN")
        if len(f) != 4:
            errors.append(f"line {n}: expected 4 fields '<pi> <j> <h> <hc>', got {len(f)}")
            continue
        if not _DEC.match(f[0]) or not _DEC.match(f[1]):
            errors.append(f"line {n}: pi and j must be decimal without leading zeros")
            continue
        if not _HEX64.match(f[2]) or not _HEX64.match(f[3]):
            errors.append(f"line {n}: h and hc must be 64 lowercase hex digits")
            continue
        key = (int(f[0]), int(f[1]))
        # Transition profile T-2: an index above 2^53 - 1 is accepted with a warning.
        if key[0] > _SAFE_INT or key[1] > _SAFE_INT:
            warnings.append(f"T-2: line {n}: pi or j is above 2^53 - 1 (rejected from 1.0.0)")
        if key in seen:
            errors.append(f"line {n}: duplicate position (pi {f[0]}, j {f[1]})")
        seen.add(key)
        lines.append((int(f[0]), int(f[1]), f[2], f[3]))
    if not fmt:
        errors.append("not a format v2 log (no 'FORMAT idemcore-log/v2' line)")
    if chain is None:
        errors.append("no CHAIN line")
    return {"lines": lines, "chain": chain, "errors": errors, "warnings": warnings}


def chain_v2(lines: Iterable[tuple]) -> str:
    """CHAIN of a format v2 log: SHA-256("idemcore-log/v2\n" || L1 || ... || Ln), Li the canonical
    position lines with their LF."""
    body = LOG_V2 + "\n" + "".join(f"{pi} {j} {h} {hc}\n" for pi, j, h, hc in lines)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def log_digests_v2(text: str) -> Dict[str, Any]:
    """Parse a format v2 log and recompute its CHAIN. ``errors`` holds parse errors and a CHAIN
    line that disagrees with the recomputed value."""
    p = parse_log_v2(text)
    errors = list(p["errors"])
    chain = chain_v2(p["lines"])
    if p["chain"] is not None and p["chain"] != chain:
        errors.append(f"CHAIN mismatch: file says {p['chain']}, recomputed {chain}")
    if not p["lines"]:
        errors.append("no position lines")
    return {"positions": len(p["lines"]), "chain": chain, "claimed_chain": p["chain"], "errors": errors, "warnings": list(p["warnings"])}


# ------------------------------------------------------------------ keys
#: JWK members that hold private or secret key material (OKP and EC "d", RSA "d p q dp dq qi oth", symmetric "k")
_PRIVATE_JWK_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    raw: bytes
    source: str = "custom"
    #: transition-profile warnings for this key (T-6: the key value is not canonical base64url)
    warnings: Tuple[str, ...] = ()

    @classmethod
    def from_jwk(cls, jwk: Mapping[str, Any], source: str = "custom") -> "TrustedKey":
        # A trusted-key list holds public keys. Refuse a key object that carries a private component, and never put its content in the message.
        if isinstance(jwk, Mapping) and any(m in jwk for m in _PRIVATE_JWK_MEMBERS):
            raise ValueError("key object carries a private component; load the public key instead")
        if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
            raise ValueError("not an Ed25519 public JWK")
        raw = b64u_decode(jwk["x"])
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        kid = "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]
        # kid may be absent; when it is present it must match the key bytes.
        if "kid" in jwk and jwk["kid"] != kid:
            raise ValueError(f"kid {jwk['kid']} does not match the key bytes ({kid})")
        warn = ("T-6: the key value x is not canonical base64url (rejected from 1.0.0)",) if b64u(raw) != jwk["x"] else ()
        return cls(kid, raw, source, warn)

    def verify(self, sig: bytes, msg: bytes) -> bool:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as e:  # pragma: no cover - exercised only without the extra
            raise ImportError("signature checks need the 'cryptography' package: pip install cryptography") from e
        try:
            Ed25519PublicKey.from_public_bytes(self.raw).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


KeysLike = Union[None, Mapping[str, Any], Sequence[Any]]


def load_keys(keys: KeysLike = None, source: str = "custom") -> List[TrustedKey]:
    """Accept ``None`` (bundled keys), a JWK, a list of JWKs/TrustedKeys, or a JWKS
    (``{"keys": [...]}``, as returned by ``GET /v1/keys``)."""
    if keys is None:
        return [TrustedKey.from_jwk(k, "bundled") for k in DEFAULT_TRUSTED_KEYS]
    if isinstance(keys, Mapping):
        keys = keys["keys"] if isinstance(keys.get("keys"), list) else [keys]
    return [k if isinstance(k, TrustedKey) else TrustedKey.from_jwk(k, source) for k in keys]


def key_set_warnings(keys: Sequence[TrustedKey]) -> List[str]:
    """Transition-profile warnings of a loaded key set: T-7 when it holds no key, then the warning of each key
    (T-6: a key value that is not canonical base64url)."""
    out: List[str] = []
    if len(keys) == 0:
        out.append("T-7: the key set has no key (rejected from 1.0.0)")
    for k in keys:
        out.extend(k.warnings)
    return out


# ------------------------------------------------------------------ results
@dataclass
class LevelResult:
    level: str
    ok: bool
    errors: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    #: transition-profile notes, each starting with its id (T-1 to T-7): accepted now, rejected from 1.0.0
    warnings: List[str] = field(default_factory=list)


@dataclass
class VerificationResult:
    ok: bool
    levels: Dict[str, LevelResult]

    @property
    def warnings(self) -> List[str]:
        """Every level's transition-profile warnings in one list (each starts with its id, T-1 to T-7)."""
        return [w for lv in self.levels.values() for w in lv.warnings]

    def __bool__(self) -> bool:
        return self.ok


def _res(level: str, errors: List[str], warnings: Optional[List[str]] = None, **details: Any) -> LevelResult:
    return LevelResult(level, not errors, errors, details, list(warnings or []))


_SOON = " (rejected from 1.0.0)"


def _whole_floats(v: Any, path: str = "$"):
    """Copy of a parsed value with every whole-valued float (20.0, 2e1) replaced by the integer, and the paths changed (T-3)."""
    if isinstance(v, float) and v == v and abs(v) <= _SAFE_INT and v == int(v):
        return int(v), [path]
    if isinstance(v, dict):
        out, hits = {}, []
        for k, x in v.items():
            out[k], h = _whole_floats(x, f"{path}.{k}")
            hits += h
        return out, hits
    if isinstance(v, (list, tuple)):
        out_l, hits = [], []
        for i, x in enumerate(v):
            y, h = _whole_floats(x, f"{path}[{i}]")
            out_l.append(y)
            hits += h
        return out_l, hits
    return v, []


def format_warnings(r: Any) -> List[str]:
    """Transition-profile warnings for a receipt object: T-3 (a whole number that was parsed from a literal with a fraction
    part or an exponent, such as 20.0), T-4 (empty id string), T-5 (negative variant or seed), T-6 (a signature that is not the canonical
    spelling of its bytes). A duplicate key and the
    literal text itself are not visible in a parsed value; use receipt_text_warnings on the JSON text."""
    if not isinstance(r, dict):
        return []
    out: List[str] = []
    for path in _whole_floats(r)[1]:
        out.append(f"T-3: {path} is a number written with a fraction part or an exponent" + _SOON)
    for k in ("receipt_id", "model_id", "engine_build", "engine_version"):
        if isinstance(r.get(k), str) and r[k] == "":
            out.append(f"T-4: {k} is empty" + _SOON)
    for k in ("variant", "seed"):
        if isinstance(r.get(k), int) and not isinstance(r[k], bool) and r[k] < 0:
            out.append(f"T-5: {k} is negative" + _SOON)
    sig = r.get("signature")
    if isinstance(sig, str) and _SIGNATURE.fullmatch(sig) and b64u(b64u_decode(sig)) != sig:
        out.append("T-6: the signature is not canonical base64url" + _SOON)
    return out


def receipt_text_warnings(text: str) -> List[str]:
    """T-3 on JSON text: a duplicate key in an object, and a number written with a fraction part or an exponent.
    Reports; it does not decide validity. The list is sorted, so two SDKs give the same list for the same text."""
    out: List[str] = []

    def pairs(items):
        seen = set()
        for k, _ in items:
            if k in seen:
                out.append(f"T-3: duplicate key {json.dumps(k, ensure_ascii=False)} in an object" + _SOON)
            seen.add(k)
        return dict(items)

    def flt(s):
        out.append(f"T-3: a number is written with a fraction part or an exponent: {s}" + _SOON)
        return float(s)

    def const(s):
        raise ValueError("not JSON: " + s)
    try:
        json.loads(text, object_pairs_hook=pairs, parse_float=flt, parse_constant=const)
    except json.JSONDecodeError as e:
        raise ValueError(f"not JSON: {e}") from None
    return sorted(out)


# ------------------------------------------------------------------ checks
def check_format(r: Any) -> List[str]:
    if not isinstance(r, dict):
        return ["receipt is not an object"]
    r = _whole_floats(r)[0]  # T-3: a whole number written with a fraction part or exponent is accepted (format_warnings reports it)
    if r.get("receipt_version") not in RECEIPT_VERSIONS:
        return [f"unsupported receipt_version {r.get('receipt_version')}"]
    r6 = r["receipt_version"] == R6_DRAFT
    required = _REQUIRED_R6 if r6 else _REQUIRED_R2 if r["receipt_version"] == "r2" else _REQUIRED_R1
    chk = chain_check_field(r)
    errs: List[str] = []
    for k, t in required.items():
        if k not in r:
            errs.append(f"missing field {k}")
        elif not isinstance(r[k], t) or isinstance(r[k], bool):
            errs.append(f"field {k} must be {t.__name__}")
    extra = [k for k in r if k not in required and k not in _OPTIONAL and not (r6 and k in _OPTIONAL_LISTS)]
    if r["receipt_version"] == "r1":
        strs = [k for k in extra if isinstance(r[k], str)]
        for k in extra:
            if k not in strs:
                errs.append(f"unknown field {k}")
        if len(strs) != _R1_LEGACY_COUNT:
            errs.append(f"r1 receipt must have {_R1_LEGACY_COUNT} more string fields, found {len(strs)}")
    else:
        for k in extra:
            errs.append(f"unknown field {k}")
    for k, t in _OPTIONAL.items():
        if k in r and not isinstance(r[k], t):
            errs.append(f"field {k} must be {t.__name__}")
    if errs:
        return errs
    if r6:
        for k in _OPTIONAL_LISTS:
            if k in r and (not isinstance(r[k], list) or not r[k]):
                errs.append(f"field {k} must be a non-empty list")
        if errs:
            return errs
        for i, it in enumerate(r.get("attachments") or []):
            at = f"attachments[{i}]"
            if not isinstance(it, dict):
                errs.append(at + " must be an object")
            elif "name" not in it or "sha256" not in it or any(k not in ("name", "sha256") and k not in _ATTACHMENT_META for k in it):
                # Text-attachment receipts carry exactly name and sha256; vision and OCR receipts also carry image metadata.
                errs.append(at + " must hold name and sha256, plus the image fields id, bytes, mime, width, height, uploaded_at and exif")
            else:
                if not isinstance(it["name"], str):
                    errs.append(at + ".name must be a string")
                if not isinstance(it["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", it["sha256"]):
                    errs.append(at + ".sha256 must be 64 lowercase hex")
                if "id" in it and (not isinstance(it["id"], str) or not re.fullmatch(r"att_[0-9a-f]{24}", it["id"])):
                    errs.append(at + ".id must be att_ followed by 24 lowercase hex")
                for k in ("bytes", "width", "height"):
                    if k in it and (not isinstance(it[k], int) or isinstance(it[k], bool) or it[k] < 1):
                        errs.append(at + "." + k + " must be a positive integer")
                if "mime" in it and (not isinstance(it["mime"], str) or it["mime"] not in _ATT_MIMES):
                    errs.append(at + ".mime is not a supported image format")
                if "uploaded_at" in it and (not isinstance(it["uploaded_at"], str)
                                            or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z", it["uploaded_at"])):
                    errs.append(at + ".uploaded_at must be RFC 3339 UTC (Z)")
                if "exif" in it:
                    e = it["exif"]
                    if not isinstance(e, dict) or not e:
                        errs.append(at + ".exif must be a non-empty object")
                    else:
                        for k, x in e.items():
                            if k not in ("datetime_original", "make", "model"):
                                errs.append(at + ".exif: unknown field " + str(k))
                            elif not isinstance(x, str) or not x or len(x) > 64:
                                errs.append(at + ".exif." + k + " must be a string (max 64)")
        if errs:
            return errs
    for k in (_HASH_FIELDS_R6 if r6 else _HASH_FIELDS):
        if not _HEX64.match(r[k]):
            errs.append(f"{k} must be 64 lowercase hex")
    if r6 and r["log_format"] != LOG_V2:
        errs.append(f"log_format must be {LOG_V2}")
    if "output_text_hash" in r and not _HEX64.match(r["output_text_hash"]):
        errs.append("output_text_hash must be 64 lowercase hex")
    for k in _COMMITMENTS:
        if k in r and not _HEX64.match(r[k]):
            errs.append(f"{k} must be 64 lowercase hex")
    if not r6 and (not isinstance(r.get(chk), str) or not _HEX16.match(r[chk])):
        errs.append(f"{chk} must be 16 lowercase hex")
    if not _KEY_ID.fullmatch(r["key_id"]):
        errs.append("key_id must be ed25519: followed by 16 lowercase hex digits")
    if not _SIGNATURE.fullmatch(r["signature"]):
        errs.append("signature must be 86 base64url characters (64 bytes, no padding)")
    if r["privacy"] not in ("hash_only", "full"):
        errs.append("privacy must be hash_only or full")
    if r["prompt_tokens"] < 1 or r["output_tokens"] < 0:
        errs.append("token counts out of range")
    if not _ISSUED.match(r["issued_at"]):
        errs.append("issued_at must be RFC 3339 UTC (Z)")
    elif not _calendar_ok(r["issued_at"]):
        errs.append("issued_at is not a date and time that exist on the calendar")
    try:
        canonical_json(r)
    except ValueError as e:
        errs.append(str(e))
    return errs


def signing_payload(receipt: Mapping[str, Any]) -> bytes:
    return SIG_DOMAIN + canonical_json(_whole_floats({k: v for k, v in receipt.items() if k != "signature"})[0])


def verify_l1(receipt: Any, keys: KeysLike = None) -> LevelResult:
    errs = check_format(receipt)
    if errs:
        return _res("L1", errs)
    warn = format_warnings(receipt)
    loaded = load_keys(keys)
    if not loaded:
        warn.append("T-7: the trusted key set has no key" + _SOON)
    trusted = {k.key_id: k for k in loaded}
    pk = trusted.get(receipt["key_id"])
    if pk is None:
        return _res("L1", [f"unknown key_id {receipt['key_id']} (not in the trusted key set)"], warn)
    try:
        sig = b64u_decode(receipt["signature"])
    except ValueError:
        return _res("L1", ["signature is not base64url"], warn)
    if len(sig) != 64 or not pk.verify(sig, signing_payload(receipt)):
        return _res("L1", ["signature does not verify"], warn)
    warn += list(pk.warnings)
    return _res("L1", [], warn, key_id=pk.key_id, key_source=pk.source)


def _verify_l2_v2(receipt: Mapping[str, Any], log_text: str) -> LevelResult:
    fmt = check_format(dict(receipt))
    if fmt:
        return _res("L2", fmt)
    d = log_digests_v2(log_text)
    errs = list(d["errors"])
    if d["chain"] != receipt.get("log_chain"):
        errs.append(f"log_chain mismatch: receipt {receipt.get('log_chain')}, log {d['chain']}")
    want = int(receipt["prompt_tokens"]) + int(receipt["output_tokens"])
    if d["positions"] != want:
        errs.append(f"log covers {d['positions']} positions, receipt says {want}")
    return _res("L2", errs, d["warnings"], positions=d["positions"], checked=["log_chain", "positions"])


def verify_l2(receipt: Mapping[str, Any], log_text: str) -> LevelResult:
    if receipt.get("receipt_version") == R6_DRAFT:
        return _verify_l2_v2(receipt, log_text)
    try:
        d = log_digests(log_text)
    except ValueError as e:
        return _res("L2", [f"log parse error: {e}"])
    errs: List[str] = []
    if d["chain_digest"] != receipt.get("chain_digest"):
        errs.append("chain_digest mismatch")
    want = int(receipt.get("prompt_tokens", 0)) + int(receipt.get("output_tokens", 0))
    if d["positions"] != want:
        errs.append(f"log covers {d['positions']} positions, receipt says {want}")
    return _res("L2", errs, positions=d["positions"], checked=["chain_digest", "positions"])


def _salt_bytes(salt: Union[None, str, bytes]) -> Optional[bytes]:
    if salt is None or isinstance(salt, bytes):
        return salt
    return b64u_decode(salt)


def verify_disclosure(receipt: Mapping[str, Any], *, messages: Optional[Sequence[Mapping[str, Any]]] = None,
                      salt: Union[None, str, bytes] = None, output_token_ids: Optional[Sequence[int]] = None,
                      output_text: Optional[str] = None) -> LevelResult:
    """Check disclosed values against the receipt. ``salt`` is the base64url string
    returned with the answer (``idemcore_salt``) or raw bytes; ignored for ``full`` receipts."""
    s = b"" if receipt.get("privacy") == "full" else _salt_bytes(salt)
    if s is None:
        return _res("disclosure", ["salt required for hash_only receipts"])
    errs: List[str] = []
    checked: List[str] = []
    if messages is not None:
        checked.append("prompt_hash")
        if prompt_hash(messages, s) != receipt.get("prompt_hash"):
            errs.append("prompt_hash mismatch")
    if output_token_ids is not None:
        checked.append("output_token_hash")
        if token_hash(list(output_token_ids), s) != receipt.get("output_token_hash"):
            errs.append("output_token_hash mismatch")
    if output_text is not None:
        if not isinstance(receipt.get("output_text_hash"), str):
            errs.append("receipt has no output_text_hash; displayed text cannot be bound")
        else:
            checked.append("output_text_hash")
            if text_hash(output_text, s) != receipt["output_text_hash"]:
                errs.append("output_text_hash mismatch")
    return _res("disclosure", errs, checked=checked)


def verify_receipt(receipt: Mapping[str, Any], *, keys: KeysLike = None, log_text: Optional[str] = None,
                   messages: Optional[Sequence[Mapping[str, Any]]] = None, salt: Union[None, str, bytes] = None,
                   output_token_ids: Optional[Sequence[int]] = None, output_text: Optional[str] = None,
                   check_signature: bool = True) -> VerificationResult:
    """Run every level the inputs allow. L1 always (unless ``check_signature=False``);
    L2 when ``log_text`` is given; disclosure when any disclosed value is given."""
    levels: Dict[str, LevelResult] = {}
    if check_signature:
        levels["L1"] = verify_l1(dict(receipt), keys)
    else:
        errs = check_format(dict(receipt))
        levels["format"] = _res("format", errs, [] if errs else format_warnings(dict(receipt)))
    if log_text is not None:
        levels["L2"] = verify_l2(receipt, log_text)
    if any(v is not None for v in (messages, output_token_ids, output_text)):
        try:
            if isinstance(salt, str):
                b64u_decode(salt)
        except ValueError:
            levels["disclosure"] = _res("disclosure", ["salt is not base64url"])  # a failed level, as in the JS SDK
        if "disclosure" not in levels:
            levels["disclosure"] = verify_disclosure(receipt, messages=messages, salt=salt,
                                                     output_token_ids=output_token_ids, output_text=output_text)
    return VerificationResult(all(lv.ok for lv in levels.values()), levels)
