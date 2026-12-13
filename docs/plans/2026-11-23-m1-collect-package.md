# M1 Implementation Plan — `collect` (agentgateway) and `package`

> Historical plan, kept as written when it was carried out. References to the
> private workspace it was written in (local paths, ticket numbers, internal
> records) were removed when it moved here. The spec it cites is now
> [`docs/spec.md`](../spec.md).

Status: draft 2026-11-23; source switched from LiteLLM to agentgateway
2026-11-29 (serving-stack decision). Done 2026-12-06:
merged as hiserra/lacrel PR #1 and released as `0.1.0a1`. Spec: `docs/spec.md`
(milestone M1). Builds on the M0 hand build, whose integrity pins carry over
unchanged.

**Goal:** A Python package `lacrel` with two subcommands, `collect`
(agentgateway source) and `package`, that turn agentgateway request logs into a
sealed package in the SPEC's on-disk format, byte-deterministically, pinned by
golden fixtures.

**Where:** public repo `github.com/hiserra/lacrel` (renamed from the
placeholder `agent-evidence` on 2026-11-24).

## Scope

In: `collect --source agentgateway`, per-tenant partitioning, the scrubber,
the normalized store,
`package` (events, chain, raw, TRACE sidecars, optional mappings copy,
README.txt with digest coverage, manifest, folder name), optional `--sign`
(sigstore keyless over `manifest.json`), an example agentgateway logging config
that adds the `lacrel.*` fields, golden fixtures, CI,
LICENSE/SECURITY/CONTRIBUTING.

Out (later milestones): `map`, `index.md`, `index.json` (M2); the Go verifier,
tamper fixtures for Go, and the AGT collector (M3). Until M2, a package has no
index files. `package` must not write stubs for them.

## Source format (checked 2026-11-25, agentgateway v1.7.0)

Input is agentgateway's SQLite request log: `collect --source agentgateway
--db PATH`, read-only (`sqlite3` URI `mode=ro`, standard library, no new
dependency). Rows come from the `request_logs` table. The
`request_log_payloads` table is never read. Gate 1 (A4-alt) passed on both the
stdout access log and SQLite; SQLite is the M1 input because its `id` is a
stable UUIDv7 per request, which `event_id` and idempotent re-collect need.
The stdout log has no stable record id (`request.id` is a per-process counter
logged only at debug level).

The gateway should run with metadata-only logging (Decision 1A): no payload
capture, so `has_payload` is `0` on every row. By default a row with
`has_payload = 1` is an error (exit 1, store not modified), because it means
the gateway is storing prompts and responses, which may be PHI.
`--allow-payload-rows` is for a deployment that captures content on purpose:
`collect` then accepts those rows and prints one stderr warning with their
count. Either way `collect` never reads `request_log_payloads`, digests stay
`""`, and each raw record keeps `has_payload`, so the package shows which
calls had content captured upstream.

The gateway config adds these fields to `attributes_json` (CEL, verified in
`validation/gateway-a4/agentgateway/agentgateway.yaml`): `lacrel.actor`
(`apiKey.name`), `lacrel.tenant`, `lacrel.target` (requested model, also read
from the body when the gateway refuses before routing), `lacrel.denial` (the
gateway's JSON `error.code` on a 4xx, for example `model_not_allowed` or
`budget_exceeded`), and `lacrel.run_id` / `lacrel.request_id` from the
client's `x-lacrel-run-id` / `x-lacrel-request-id` headers. M1 ships them as
`examples/agentgateway/lacrel-logging.yaml`, under `database.add` only: the
Gate 1 config also set them under `accessLog.add`, and the gateway then writes
each key twice into `attributes_json`. `collect` parses `attributes_json` with
duplicate detection: identical duplicates are accepted, conflicting ones are
an error.

| Event field | From row |
| --- | --- |
| `event_id` | `uuid5(NS, "agentgateway:" + id)`, NS = `uuid5(NAMESPACE_URL, "https://github.com/hiserra/lacrel")` |
| `recorded_at` | `started_at` (RFC 3339 with offset), converted to UTC, truncated to seconds, `YYYY-MM-DDTHH:MM:SSZ` |
| `run_id` | `lacrel.run_id` if non-empty, else `trace_id`, else the event's own `event_id` (a run of one call, so unrelated calls are never grouped) |
| `actor` | `agentgateway_user`, else attribute `agw.api_key.name`, else `"unknown"` |
| `action` | `"model call"` |
| `target` | `gen_ai_request_model`, else `lacrel.target`, else `""` |
| `input_digest` | `""` (body not captured; SPEC empty digest rule) |
| `output_digest` | `""` (body not captured) |
| `verdict` | see below |
| `policy_ref` | deny: `agentgateway:<reason>`, plus `:<lacrel.denial>` when non-empty (for example `agentgateway:RateLimit:budget_exceeded`); else `agentgateway-key:<actor>` if the actor is known; else `""` |
| `raw_ref` | `raw/agentgateway/<event_id>.json` |

Verdict, first match wins, using `http_status` and the `reason` attribute:
2xx → `allow`; `reason == "APIKeyAuth"` → `deny` (401, missing or bad key);
`reason == "RateLimit"` → `deny` (429, request-rate limit or token budget;
`lacrel.denial == "budget_exceeded"` tells them apart); 403 with a non-empty
`lacrel.denial` → `deny` (the gateway's own refusal, such as
`model_not_allowed`; its `reason` is the generic `DirectResponse`); anything
else → `n/a` (an upstream engine error, not a policy decision). Gate 1 observed
every deny branch with these exact values.

Raw records keep an allowlist of fields only. Row columns kept: `id`,
`started_at`, `completed_at`, `duration_ms`, `trace_id`, `span_id`,
`http_status`, `error`, the `gen_ai_*` columns, token counts,
`agentgateway_user`, `agentgateway_group`, `has_payload`. Attributes kept:
`gateway`, `listener`, `route`, `endpoint`, `protocol`, `http.method`,
`http.path`, `http.status`, `reason`, `error`, the `gen_ai.*` metadata keys by
name (`gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`,
`gen_ai.response.model`, `gen_ai.request.max_tokens`, `gen_ai.usage.input_tokens`,
`gen_ai.usage.output_tokens`; never by prefix, because the OpenTelemetry GenAI
conventions also define content keys such as `gen_ai.input.messages`),
`agw.ai.original_model`, `agw.api_key.name`, and every `lacrel.*` key. Dropped
on purpose: `src.addr` (client IP), `http.host`, `user_agent_name` and
`user_agent.name`, `connection.id` and `request.id` (per-process counters),
`cost`, and every field not on the list. Raw files are RFC 8785 bytes plus
`\n`; the kept attributes are nested under `attributes` as a parsed object.
Events, chain, and manifest stay strings-and-integers only.

## Scrubber

Runs inside `collect` before anything is written. Default regexes: SSN-shaped,
email, US phone. `--scrub-patterns FILE` adds one regex per line. Matches become
`[REDACTED:<name>]`. With metadata-only logging there are no bodies, so the
scrubber walks the strings that can carry caller text: the `error` column and
the `error`, `lacrel.target`, and `lacrel.denial` attributes. `--digest-only`
exists for the AGT collector (M3) and is a no-op for this source.

## Store (collect output)

```text
<store>/events.jsonl       canonical, sorted (recorded_at, event_id), unique ids
<store>/raw/agentgateway/*.json  scrubbed allowlisted rows
```

`collect` is idempotent. Re-reading the same log gives the same store. A
repeated `event_id` with identical bytes is skipped. A repeated id with
different bytes is an error (exit 1), and the store is not modified.

## Tenant partitioning

One gateway serves every tenant, so its log holds every tenant's calls. Each
customer must receive only their own events. `collect` therefore writes one
store per tenant, and `package` seals one store at a time:

`lacrel collect --source agentgateway --db PATH --store DIR
(--tenant NAME | --untenanted)`

- The tenant comes from the `lacrel.tenant` attribute, which the gateway sets
  from the API key's `tenant` metadata (`apiKey.tenant`). The operator writes
  that metadata on each key; the client cannot set or change it. Client
  headers (`x-lacrel-run-id`, `x-lacrel-request-id`) never decide the tenant.
- `--tenant NAME` keeps only rows whose `lacrel.tenant` equals `NAME`.
- `--untenanted` keeps only rows with no `lacrel.tenant`: refusals before a key
  is matched, such as a 401 with a missing or unknown key. These are the
  operator's own evidence (failed access attempts) and belong to no customer.
- Exactly one of the two is required. Running `collect` once per tenant, plus
  once with `--untenanted`, covers every row exactly once.
- A store remembers its partition in `<store>/partition.json`
  (`{"source":"agentgateway","tenant":"north"}`, or `"tenant":null` for
  untenanted). Collecting into an existing store with a different partition is
  an error (exit 1, store not modified), so two tenants can never be mixed in
  one store by a typo.
- A denied call stays with the caller's tenant even when it names another
  tenant's model: north's 403 for `south-model` is north's event, because north
  sent it. The model name is the caller's own request text.

## Package

`lacrel package STORE --name NAME --out DIR --data-class CLASS
[--date YYYYMMDD] [--mappings DIR] [--signer-identity ID --signer-issuer URL]
[--sign]`

- `README.txt` names the partition it seals (the tenant, or "untenanted:
  gateway-level refusals") from `partition.json`, plus the digest coverage.
  `partition.json` itself stays in the store and is not copied into the package.
- `--date` defaults to `SOURCE_DATE_EPOCH` if set, else today (UTC). It names
  the folder and is printed in README.txt. It is the only input besides the
  store that reaches the bytes.
- Chain, manifest, and folder name use the M0 pins exactly: genesis
  `SHA256("agent-evidence-v0")`, hex-prev || line-without-newline, chain entry
  keys `event_id/hash/prev_hash`, manifest keys as M0 (`generated_by` =
  `lacrel <version>`; `spec` stays `agent-evidence spec v1 (2026-11-18)`), self-excluding manifest, shorthash = tip[:8].
- TRACE sidecar per run, `raw/trace/<run_id>.json`, isolated in `trace.py`.
- Output goes to a temp dir, then is renamed. An existing target is an error.
- `--sign` signs `manifest.json` with sigstore keyless (ambient CI credential
  if detected, else the browser flow) and writes `signature.bundle`.

## Tests (test-first, pytest)

1. Canonical: rfc8785 bytes for the events; rejects floats in events.
2. Normalize: each table row above, each verdict branch, `""` digests, the
   `event_id` run fallback, a `has_payload = 1` row rejected by default and
   accepted with `--allow-payload-rows` (one warning, same events),
   conflicting duplicate attribute keys rejected (identical ones accepted).
3. Scrubber: default patterns and extra patterns on `error` and the scrubbed
   attributes.
4. Store: idempotent re-collect; conflicting duplicate rejected, store intact.
5. Chain/manifest: M1 chain code reproduces the M0 package
   `longhorn-demo-20261120-e6e1b968` chain byte for byte. Replay and manifest
   checks live in `tests/helpers.py`, written independently of `src/`; the
   shipped verifier is the Go binary (M3).
6. Golden: fixture log → `collect --tenant north`, `--tenant south`, and
   `--untenanted` → `package --date 20261123` for each equals
   `tests/golden/<partition>/` byte for byte (every file, plus the folder
   name).
   `UPDATE_GOLDEN=1` regenerates. A golden diff is a format change.
7. Determinism: two full runs in separate temp dirs give identical trees.
8. CLI: exit 0 on success, 1 on a data error, 2 on a usage error (click); one-line `error:` messages.
9. Partitioning: every fixture row lands in exactly one of the three stores;
   each store holds zero events of another partition; a store reused with a
   different `--tenant` is rejected and left intact; neither or both of
   `--tenant` and `--untenanted` is a usage error (exit 2).

The fixture `tests/fixtures/agentgateway/request_logs.jsonl` is the six
`request_logs` rows that Gate 1 captured on 2026-11-25
, with fictional data only, already leak-scanned. Tests load
it into a temporary SQLite database with the v1.7.0 `request_logs` schema, so
no binary database is committed. It covers allow (two tenants), 403
`model_not_allowed` deny, 429 request-rate deny, 429 `budget_exceeded` deny,
and 401 missing-key deny. Upstream `n/a` (a 5xx with an `endpoint` and no
`reason`), `has_payload = 1`, and conflicting duplicate keys are unit tests on
edited copies.

The fixture splits into north (3 rows: 403 deny, allow, 429 rate deny),
south (2 rows: allow, 429 budget deny), and untenanted (1 row: 401). Each
golden `README.txt` states its tenant and its digest coverage, for example
`input digests: 0 of 3 events; output digests: 0 of 3` for north.

## Dependencies

Runtime (latest at 2026-11-23, used as floors): `click` 8.5.1, `pydantic` 2.14.4,
`rfc8785` 0.1.4, `sigstore` 4.6.0. Test: `pytest`. Build:
`hatchling`. Python 3.12+. All on the SPEC allowlist (`hatchling` is
build-only).

## Open items for the owner

All closed 2026-12-06 except the last.

- GitHub repo `hiserra/lacrel`: public. `main` requires a pull request,
  signed commits, and the checks `test (3.12)`, `test (3.13)`,
  `test (3.14)`, `build`, `checks` and `trajan`; force pushes are blocked.
- PyPI name `lacrel`: held. `0.1.0a1` was uploaded through the
  release workflow (spec, Milestones) to TestPyPI and PyPI, and both
  pending trusted publishers became normal ones. Plain `pip install lacrel`
  still installs the alpha while no stable release exists, so the README
  installs with `--pre` and calls it a pre-release.
- Release signing identity: the GitHub Actions workflow (SPEC). Until then,
  `--sign` is a manual step with the role identity.
