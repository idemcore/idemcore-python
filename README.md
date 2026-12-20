# idemcore (Python SDK)

Python client for the [Idemcore](https://idemcore.net) API. Every chat answer comes
with a signed receipt, and this package can check that receipt on your own machine.

* Chat completions (plain or streaming) that return the answer text **and** its receipt id.
* Fetch a receipt and its public token log.
* Verify receipts locally: Ed25519 signature (L1), token-log chain (L2), and your
  prompt / answer against the receipt's salted commitments (disclosure).
* Server-side checks: remote verify, replay on an independent build (L3), audit export.
* Sync and asyncio clients. Python 3.9+. Dependency: `cryptography`. Since 0.3.3, offline verification covers r6-draft receipts (current production chat receipts) and their format v2 logs, the same rules as `@idemcore/sdk` 0.3.3.

Decoding is greedy: **temperature is fixed at 0** (and `n` at 1). Sending any other
temperature raises `InvalidRequestError` before a request is made.

## Install

```sh
pip install idemcore
```

## Get an API key

1. Sign in to the console at <https://console.idemcore.net/#/login> (the public
   preview is free, with preview limits).
2. Create an API key. New keys start with `idc_live_` (older `ick_` keys keep working) and are shown only once.
3. Export it:

```sh
export IDEMCORE_API_KEY="idc_live_..."
```

The client reads `IDEMCORE_API_KEY` (and, optionally, `IDEMCORE_BASE_URL`, default
`https://api.idemcore.net`). You can also pass `Idemcore(api_key=...)`.

### Other credentials (CI, bots, service accounts)

```python
Idemcore(access_token=os.environ["CI_IDEMCORE_TOKEN"])     # a ready idt_ token, not refreshed
Idemcore(key_file="sa-key.json", scopes=["chat"])          # service-account key file
Idemcore(service_account_key=json.loads(key_json))         # a parsed key file
```

With no credential argument the client reads, in the same order as the CLI: `IDEMCORE_ACCESS_TOKEN`
(alias `IDEMCORE_TOKEN`), `IDEMCORE_API_KEY`, then `IDEMCORE_CREDENTIALS_FILE` (a service-account or API key
file). Service-account keys are exchanged for short-lived access tokens (OAuth client credentials) that are reused
until a minute before they expire and renewed once if the API answers 401. Create a key with
`idemcore service-accounts keys create SA --output-file sa-key.json`.

## Quickstart

```python
from idemcore import Idemcore

client = Idemcore()
model = client.models()[0]["id"]   # pass a model id explicitly

r = client.chat("Name the three primary colours.", model=model, max_tokens=64)
print(r.text)
print(r.receipt_id)          # rcpt_...

# Verify on this machine: signature, token-log chain, and that the receipt
# commits to exactly this prompt and this answer.
result = client.verify_local(r)
print(result.ok)             # True
for name, level in result.levels.items():
    print(name, level.ok, level.errors)
```

`r.receipt` is the full signed receipt, `r.salt` the base64url salt of a
`hash_only` receipt (the default privacy mode). Anyone with the salt and the text
can check the commitments, so keep the salt with the conversation.

### Streaming

```python
with client.chat_stream("Write a haiku about receipts.", model=model) as stream:
    for chunk in stream:
        print(chunk.delta, end="", flush=True)

print()
print(stream.result.receipt_id)   # the receipt arrives with the last chunk
```

### Async

```python
import asyncio
from idemcore import AsyncIdemcore

async def main():
    client = AsyncIdemcore()
    model = (await client.models())[0]["id"]
    r = await client.chat("Hello", model=model)
    print(r.text, r.receipt_id)

asyncio.run(main())
```

### Receipts, logs and server-side checks

```python
receipt = client.get_receipt("rcpt_...")             # GET /v1/receipts/{id}
log = client.get_receipt_log("rcpt_...")             # GET /v1/receipts/{id}/log
print(log.log_format)                                # idemcore-log/r1-public
# get_receipt_log has no log_format parameter; it returns the log the API
# serves by default. A format v2 log text (FORMAT idemcore-log/v2, the log an
# r6-draft receipt commits to) is checked offline with
# idemcore.verify_receipt(receipt, log_text=...) since 0.3.3.

client.verify_remote(r.receipt, messages=r.messages, salt=r.salt,
                     output_token_ids=r.output_token_ids)   # POST /v1/receipts/verify
client.replay_result(r)                              # POST /v1/receipts/replay (L3)
lines = client.audit_export("2026-10-01", "2026-10-31")     # POST /v1/audit/export (NDJSON lines)
client.models()                                      # GET /v1/models
client.keys()                                        # GET /v1/keys (signing keys, JWKS)
```

### Offline verification without the client

```python
from idemcore.verify import verify_receipt

res = verify_receipt(receipt, log_text=log_text,
                     messages=messages, salt=salt, output_token_ids=output_ids)
```

The production receipt-signing public key is bundled
(`idemcore.verify.DEFAULT_TRUSTED_KEYS`); pass `keys=client.keys()` to use the live
key set instead.

`idemcore.verify` uses the standard library (and `cryptography` for the signature check) and makes no network call, so offline verification needs no separate entry point: import it as shown above.

## Reproducible agents (record, replay, verify)

Record a whole agent run (model calls with their receipts, tool calls, approvals) as a hash-chained trace,
verify it offline, and replay it with a bit-identical check. Recorded tool results are fed back, so tools never run twice.

```python
from idemcore import trace
s = trace.Session(client)
city = s.chat("Which city is the Eiffel Tower in? One word.", max_tokens=8).text
w = s.tool("get_weather", {"city": city}, get_weather)
s.save("run.trace.json")
```

```bash
python -m idemcore trace verify run.trace.json
python -m idemcore trace replay run.trace.json
```

See [docs/agent-replay.md](https://github.com/idemcore/idemcore-python/blob/main/docs/agent-replay.md) ([Tiếng Việt](https://github.com/idemcore/idemcore-python/blob/main/docs/agent-replay.vi.md)) and [examples/agent_replay.py](https://github.com/idemcore/idemcore-python/blob/main/examples/agent_replay.py).

## Errors

All errors derive from `idemcore.IdemcoreError` and carry `status`, `type` and
`message`: `AuthenticationError` (401), `PermissionDeniedError` (403, key lacks a
scope), `NotFoundError` (404), `ConflictError` (409), `InvalidRequestError` (400/415), `RateLimitError`
(429, see `.retry_after`), `InsufficientQuotaError` (429), `ServiceUnavailableError`
(503, see `.code` and `.retry_after`), `InternalServerError` (5xx), `APIConnectionError` (network). GET requests are
retried on 429/503 (`max_retries`, default 2). POST requests, including chat, are
retried only when the API returns HTTP 503 with `code` `warming_up` (the model is
starting and nothing was billed). Those retries honor `Retry-After` and stop after
`cold_start_timeout` seconds of waiting (default 120; pass `0` to disable). Other
POST failures are not retried, so a retry never creates a second receipt behind
your back.

## Using the OpenAI SDK instead

The API is OpenAI-compatible, so `openai.OpenAI(base_url="https://api.idemcore.net/v1",
api_key=...)` also works; the receipt is in the response's `idemcore_receipt` field.
This package adds typed receipts and local verification.

## Development

```sh
pip install -e .
python -m unittest discover -s tests          # mocked API, no network
IDEMCORE_LIVE=1 python -m unittest tests.test_client.LiveSmoke   # GET /health only
```

## License

Apache-2.0
