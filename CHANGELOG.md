# Changelog

## 0.5.2

- Typing: `Message["content"]` accepts a list of OpenAI-style multimodal content parts (`{"type": "text", "text": ...}` and `{"type": "image_url", "image_url": {"url": ..., "detail": ...}}`) as well as plain text, for vision and OCR models. New exported types: `MessageContent`, `ContentPart`, `TextContentPart`, `ImageURLContentPart`, `ImageURL`. Runtime behavior is unchanged: part lists were already sent as given.
- Offline verification: receipts from vision and OCR models carry the optional SHA-256 fields `input_commitment_sha256`, `output_commitment_sha256` and `output_tokens_sha256`. They are accepted when present and must be 64 lowercase hex; unknown fields are still rejected. Their r6-draft `attachments` entries may also carry the image metadata `id`, `bytes`, `mime`, `width`, `height`, `uploaded_at` and `exif`, which is checked when present. Text receipts verify as before.

## 0.5.1

- Client: POST requests, including `chat` and `chat_stream`, retry HTTP 503 responses whose error `code` is `warming_up`. The client honors `Retry-After` (each wait is at most 30 seconds; 3 seconds if the header is missing or invalid) and stops after `cold_start_timeout` seconds of waiting (default 120; `0` disables the wait). Other POST failures, including a generic 503, 429, 500, and connection errors, are still not retried. GET retry behavior is unchanged. `IdemcoreError` exposes `code` and `retry_after` when the API sends them.

## 0.5.0

Verification follows the Idemcore receipt and log specification 1.0.0-rc.1. Rules marked T-1 to T-7 are accepted with a warning now and rejected from 1.0.0. Valid r1, r2 and r6-draft receipts are accepted as before; no key order, receipt hash or receipt format changed.

- **Trace hashes (W-01):** trace_json now writes numbers in the RFC 8785 form, the form the JS SDK writes. This changes the hash of a Python-recorded trace whose tool arguments or results hold a number written with an exponent (for example 1e-07 is now 1e-7); receipts are unchanged. Re-record such a trace with 0.5.0, or verify the old trace with 0.3.4.
- Transition profile: verification results carry a warnings list; T-1 to T-7 inputs are accepted with a warning that starts with the id (format_warnings, receipt_text_warnings, key_set_warnings, LevelResult.warnings, VerificationResult.warnings).
- verify.check_format: key_id must be ed25519: followed by 16 lowercase hex digits; signature must be 86 base64url characters (a non-canonical last character gives the T-6 warning); issued_at must exist on the calendar (year 0001 to 9999, leap day and second 60 valid). Rejected in both profiles.
- verify.parse_log_v2, text input: a control character, DEL, NUL, a non-ASCII character, a CR inside a line or a missing final LF is rejected. Pre-split line lists are unchanged.
- verify.check_format: r6-draft attachments items are checked.
- trace.verify_trace: a step index above 2^53 - 1 is accepted with the T-2 warning when it is the only cause of failure (rejected from 1.0.0); a trace signature whose alg is not Ed25519 is rejected.
- TrustedKey.from_jwk() and load_keys() refuse a key object with a private component (d, p, q, dp, dq, qi, oth, k); the message carries no key material.
- Client: a 403 on chat names the chat scope, and the scope hint uses a whole-token match; verify_receipt with a salt that is not base64url returns a failed disclosure level instead of raising; audit_export() passes an unknown format through to the server; a chat answer without a receipt id raises IdemcoreError; APIConnectionError has type "connection_error"; replay() passes the build value through.
- README: offline verification needs no separate entry point; import idemcore.verify.

## 0.3.4

- A 403 (`PermissionDeniedError`) now names the scope the endpoint needs, for example `receipts:read` for `get_receipt` / `get_log`, `receipts:verify` for `verify_remote` / `replay`, and `audit:export` for `audit_export`.
- Docs: `verify_remote` and `verify_trace` are described in the SDK documentation. No API or receipt format change.

## 0.3.3

- Offline verification of **r6-draft** receipts (current production chat receipts), matching
  `@idemcore/sdk` 0.3.3: L1 accepts the r6-draft fields (`log_format`, `log_chain`, optional
  `request_id` and a non-empty `attachments` list); L2 parses the format v2 log
  (`FORMAT idemcore-log/v2`), recomputes its CHAIN and checks it against `log_chain` and the
  position count. New `verify.parse_log_v2`, `chain_v2`, `log_digests_v2`, `R6_DRAFT`, `LOG_V2`.
  r1 and r2 receipts and their logs verify as before. No receipt format change.
- Tests: the public r6-draft vectors (base, optional fields, share), a synthetic chat vector with
  disclosure, and a 40-case tamper battery (every case rejected).

## 0.3.2

- Auth: `access_token=` (or `IDEMCORE_ACCESS_TOKEN` / `IDEMCORE_TOKEN`), `service_account_key=`, `key_file=`
  (or `IDEMCORE_CREDENTIALS_FILE`) and `scopes=`. Service-account keys are exchanged for short-lived access
  tokens with OAuth client credentials, reused until a minute before expiry and renewed once on 401. The
  environment is read in the CLI's order (access token, API key, credentials file). `repr()` shows only the
  credential kind.
- README links to docs and examples use absolute GitHub URLs so they work on PyPI.
- README notes that `get_receipt_log` has no `log_format` parameter (format v2
  logs are checked with `idemcore-verify` 0.4.0 or later).
- Tests include the JS SDK's `js.trace.json` fixture and its test public key, so
  the cross-language trace test runs instead of being skipped.

## 0.3.1 (2026-11-20)

- No longer depends on `idemcore-verify`; the only dependency is `cryptography`.
  The SDK works alongside `idemcore-verify` 0.4.0, which checks format v2 logs.
- L2 recomputes the receipt's SHA-256 `chain_digest` from the public log and checks
  the position count. The 16-hex chain check field is no longer recomputed locally.
  Passing a format v2 log to L2 reports that it should be checked with
  `idemcore-verify` 0.4.0 or later.
- New `verify.receipt_field(receipt, name)` reads an r2 field name from r1 or r2
  receipts. Trace replay uses it to compare receipts across formats.

## 0.3.0 (2026-11-05)

- Receipt verification accepts format **r2** as well as r1. r2 renames three
  fields (for example `seed`→`variant`); the signing domain and algorithm are
  unchanged. Existing r1 receipts still verify.
- The live API returns r2 receipts to this SDK (User-Agent 0.3.0). SDKs ≤0.2.x still
  receive r1.
- Trace replay compares aliased receipt fields across r1/r2.
- Interchangeable with the JavaScript SDK (`@idemcore/sdk` 0.3.0).

## 0.2.0 (2026-11-01)

- New `idemcore.trace`: reproducible agents. Record a whole agent run (model calls with
  their signed receipts, tool calls, approvals and other notes) as a hash-chained trace
  (`idemcore-trace/r1`), optionally signed with your own Ed25519 key.
- `verify_trace()` checks a trace offline: chain, step hashes, receipt signatures and
  commitments, and trace signatures (pin signers with `trusted_signers`).
- `replay()` re-sends the recorded model requests and checks that every answer is
  bit-identical (token ids, text, chain digest). With `agent=`, your agent code runs again
  and recorded tool results are fed back, so tools are never executed twice; any change
  in calls or arguments is reported as a divergence.
- CLI: `python -m idemcore trace verify|show|replay FILE` (also `idemcore-trace`).
- Traces are interchangeable with the JavaScript SDK (`@idemcore/sdk` 0.2.0).
- Docs: `docs/agent-replay.md`, example `examples/agent_replay.py`.

## 0.1.2 (2026-11-01)

- Source repository is now public. Package metadata lists Source, Issues, Documentation
  and Changelog links.
- Added SECURITY.md and CONTRIBUTING.md.
- No code changes.

## 0.1.1 (2026-11-01)

- README: the quickstart, streaming and async examples now pass `model` explicitly
  (read from `client.models()`), since the API requires a model id.
- Release published from GitHub Actions with PyPI Trusted Publishing.

## 0.1.0 (2026-11-01)

- First release: sync and async clients, streaming, signed receipts and local
  receipt verification.
