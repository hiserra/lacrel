# lacrel M1 rework: agentgateway collector — Implementation Plan

> Historical plan, kept as written when it was carried out. References to the
> private workspace it was written in (local paths, ticket numbers, internal
> records) were removed when it moved here. The spec it cites is now
> [`docs/spec.md`](../spec.md).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace lacrel's LiteLLM collector with `collect --source agentgateway`
(SQLite request log, per-tenant stores) and keep `package` byte-deterministic,
pinned by three golden packages (north, south, untenanted).

**Architecture:** A new `collectors/agentgateway.py` reads `request_logs`
read-only, filters one partition, scrubs and allowlists each row, and returns
`(Event, raw)` pairs. `Store` gains `partition.json`. `package` reads it and
states the partition and digest coverage in README.txt. Everything else
(canonical, chain, manifest, sign) stays as is. The LiteLLM collector, hook,
tests, fixture, fixture script and `--digest-only` are deleted.

**Tech Stack:** Python 3.12+, click, pydantic, rfc8785, sqlite3 (stdlib), pytest.

**Spec:** [`2026-11-23-m1-collect-package.md`](2026-11-23-m1-collect-package.md),
which implements `docs/spec.md` milestone M1.

**Repo:** `hiserra/lacrel`.
Work on a local branch `m1-agentgateway`. **Never push, open a PR, or publish.**
Commits are signed automatically with the lacrel key (repo-local config).

**Test command:** `$VENV/bin/python -m pytest -q` from the lacrel root, where
`$VENV` is a virtualenv with an editable install of lacrel with `[test]`. Hook tests:
`$VENV/bin/python -m pytest -q .trunk/tests`.

## Global Constraints

- Python `>=3.12`; no new runtime dependency (sqlite3 and uuid are stdlib).
- Events, chain, manifest, partition.json: RFC 8785 bytes + `\n`, strings and integers only (`canonical.event_line`).
- Raw files: `canonical.line(raw)` (RFC 8785 + `\n`); kept attributes nested under `"attributes"` as a parsed object.
- `event_id = str(uuid5(NS, "agentgateway:" + row.id))`, `NS = uuid5(NAMESPACE_URL, "https://github.com/hiserra/lacrel")`.
- `recorded_at`: `started_at` → UTC, truncated to seconds, `YYYY-MM-DDTHH:MM:SSZ`.
- `input_digest` and `output_digest` are `""` for this source.
- `raw_ref = raw/agentgateway/<event_id>.json`.
- `request_log_payloads` is never read. The DB is opened read-only (`mode=ro`).
- Chain genesis `SHA256("agent-evidence-v0")`; manifest `spec` stays `agent-evidence spec v1 (2026-11-18)`. Unchanged code; don't touch.
- CLI exit codes: 0 success, 1 data error (one line `error: ...` on stderr), 2 usage error.
- Golden package args: `--name longhorn-m1 --data-class fictional-demo --date 20261123`.
- `"litellm"` stays a valid `source` value in the schema (M0 compatibility). `--digest-only` is removed until M3 (owner decision 2026-11-30).

## Decisions this plan makes (the spec leaves them open)

- **Payload rows are checked on the rows kept for this partition only.** Every row is in exactly one partition, so running all partitions still catches every `has_payload = 1` row. One tenant's collect does not fail because of another tenant's rows. Attributes are parsed for every row, though, because the tenant is read from them, so a conflicting duplicate anywhere fails the run.
- **An empty `lacrel.tenant` (`""`) counts as untenanted.** A key with no tenant metadata then falls to the operator's store, never to a customer's.
- **Columns are selected by name, never `SELECT *`.** New upstream columns cannot leak in. A missing column fails with a message that names it.
- **Null columns are kept as `null`** in the raw record, so every raw file has the same keys.
- **`partition.json` is written even when a collect adds 0 events**, so the store is claimed. `package` requires it.

## Review Focus

1. **A DB path with `?`, `#` or spaces:** it must open read-only, not be parsed as URI options. Use `Path.resolve().as_uri() + "?mode=ro"`. Test in Task 3.
2. **A row with `started_at` and no UTC offset:** this is a data error naming the row id, not a local-time guess. Test in Task 2.
3. **A row whose tenant is `""`:** it lands only in `--untenanted`. Test in Task 3.
4. **Text in `error` / `lacrel.target` / `lacrel.denial` containing an email:** it is redacted in the raw file and in the event's `target` / `policy_ref`. Test in Task 2.
5. **Content in `request_log_payloads` with `--allow-payload-rows`:** it never reaches any byte of the store. Test in Task 3.

---

### Task 1: Schema accepts agentgateway events; TRACE skips empty targets

**Files:**
- Modify: `src/lacrel/schema.py:17,22-23`
- Modify: `src/lacrel/trace.py:34`
- Test: `tests/test_core.py`

**Interfaces:**
- Produces: `Event.source` accepts `"agentgateway"`; `input_digest` / `output_digest` accept `""` or 64 hex.

- [ ] **Step 0: Branch.** `git switch -c m1-agentgateway` in the lacrel repo.
- [ ] **Step 1: Write failing tests** in `tests/test_core.py`:

```python
def _event(**kw):
    base = dict(event_id="01a214e0-9e23-7080-8413-8bc2f9aa7134", recorded_at="2026-11-25T22:43:14Z",
                source="agentgateway", run_id="r", actor="north", action="model call", target="",
                input_digest="", output_digest="", verdict="deny", policy_ref="",
                raw_ref="raw/agentgateway/x.json")
    return Event.model_validate(base | kw)

def test_agentgateway_event_with_empty_digests_is_valid():
    assert _event().input_digest == ""

@pytest.mark.parametrize("bad", ["abc", "A" * 64, " " * 64])
def test_digest_must_be_empty_or_hex64(bad):
    with pytest.raises(EvidenceError):
        _event(input_digest=bad)

def test_trace_models_skip_empty_targets(tmp_path):
    from lacrel import trace
    e1, e2 = _event(target=""), _event(event_id="01a214e0-9e27-71de-bef2-8173bc875566", target="north-model")
    for e in (e1, e2):
        (tmp_path / e.raw_ref).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / e.raw_ref).write_bytes(b"{}\n")
    trace.write(tmp_path, [e1, e2], "fictional-demo")
    record = json.loads((tmp_path / "raw/trace/r.json").read_bytes())
    assert record["models"] == ["north-model"]
```

(Both events share `raw_ref` in this test; that is fine for `trace.write`.)

- [ ] **Step 2: Run and see them fail.** `pytest -q tests/test_core.py`. Expected: the 3 new tests fail (source literal / digest pattern / `""` in models).
- [ ] **Step 3: Implement.** `source: Literal["litellm", "agt", "agentgateway"]`; a digest pattern `^([0-9a-f]{64})?$` for both digests; in `trace.write`, `"models": sorted({e.target for e in run if e.target})`.
- [ ] **Step 4: Run the full suite.** Expected: all pass (existing LiteLLM goldens are unchanged, because their targets are never empty).
- [ ] **Step 5: Commit.** `feat(schema): accept agentgateway events with empty digests`

### Task 2: agentgateway row → (Event, raw)

**Files:**
- Create: `src/lacrel/collectors/agentgateway.py`
- Create: `tests/fixtures/agentgateway/request_logs.jsonl` (copy of `validation/out-a4-agentgateway-2026-11-25/a4-agentgateway-fixture.jsonl` from agent-evidence, byte for byte)
- Create: `tests/test_agentgateway.py`

**Interfaces:**
- Produces:
  - `NAMESPACE: uuid.UUID`
  - `event_id(row_id: str) -> str`
  - `parse_attributes(text: str) -> dict` — `EvidenceError` on conflicting duplicate keys or non-object JSON
  - `tenant_of(attrs: dict) -> str | None` — `None` when `lacrel.tenant` is missing or `""`
  - `normalize(row: dict, attrs: dict, scrubber: Scrubber) -> tuple[Event, dict]` — `row` is the selected columns as a dict, `attrs` is `parse_attributes(row["attributes_json"])`
  - `KEEP_COLUMNS: tuple[str, ...]` (used by Task 3 for the SELECT)

Pinned values:

```python
KEEP_COLUMNS = ("id", "started_at", "completed_at", "duration_ms", "trace_id", "span_id",
    "http_status", "error", "gen_ai_operation_name", "gen_ai_provider_name",
    "gen_ai_request_model", "gen_ai_response_model", "input_tokens", "output_tokens",
    "total_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
    "reasoning_tokens", "agentgateway_user", "agentgateway_group", "has_payload")
KEEP_ATTRS = frozenset({"gateway", "listener", "route", "endpoint", "protocol", "http.method",
    "http.path", "http.status", "reason", "error", "agw.ai.original_model", "agw.api_key.name"})
KEEP_ATTR_PREFIXES = ("gen_ai.", "lacrel.")
SCRUB_ATTRS = ("error", "lacrel.target", "lacrel.denial")  # plus the `error` column
```

Raw record = `{c: row[c] for c in KEEP_COLUMNS} | {"attributes": kept_attrs}`, scrubbed before the event is derived. Event fields come from the spec's mapping table and verdict rules. Here they are as test assertions over the six fixture rows (index = line number − 1):

| Row | verdict | actor | target | policy_ref | run_id |
| --- | --- | --- | --- | --- | --- |
| 0 (403) | deny | north | south-model | `agentgateway:DirectResponse:model_not_allowed` | `lacrel-val-run-fa15a282-…` |
| 1 (200) | allow | north | north-model | `agentgateway-key:north` | same |
| 2 (429) | deny | north | `""` | `agentgateway:RateLimit` | same |
| 3 (200) | allow | south | south-model | `agentgateway-key:south` | `lacrel-val-run-23cb7d43-…` |
| 4 (429) | deny | south | `""` | `agentgateway:RateLimit:budget_exceeded` | same |
| 5 (401) | deny | unknown | `""` | `agentgateway:APIKeyAuth` | `lacrel-val-run-1d95f0d1-…` |

- [ ] **Step 1: Write failing tests** in `tests/test_agentgateway.py`. Load the rows with `json.loads` per line and call `normalize(row, parse_attributes(row["attributes_json"]), Scrubber.default())`. Tests:
  - `test_fixture_rows_map_per_table` (parametrized over the table above, plus `action == "model call"`, `source == "agentgateway"`, both digests `""`, `raw_ref == f"raw/agentgateway/{event_id}.json"`)
  - `test_event_id_is_uuid5_of_row_id`: row 0 → `event_id("01a214e0-9e23-7080-8413-8bc2f9aa7134")`, and equals `str(uuid.uuid5(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/hiserra/lacrel"), "agentgateway:01a214e0-9e23-7080-8413-8bc2f9aa7134"))`
  - `test_recorded_at_is_utc_seconds`: row 0 → `"2026-11-25T22:43:14Z"`; edited `started_at="2026-11-25T17:43:14.9-05:00"` → `"2026-11-25T22:43:14Z"`
  - `test_started_at_without_offset_is_an_error`: `"2026-11-25T22:43:14"` → `EvidenceError` whose message contains the row id
  - `test_run_id_fallbacks`: no `lacrel.run_id` and `trace_id="t1"` → `"t1"`; neither → the event's own `event_id`; `lacrel.run_id == ""` counts as absent
  - `test_upstream_5xx_is_na`: row 1 edited to `http_status=502`, no `reason` → `verdict == "n/a"`, `policy_ref == "agentgateway-key:north"`
  - `test_403_without_denial_is_na`: row 0 with `lacrel.denial` removed → `n/a`
  - `test_raw_keeps_allowlist_only`: row 0 raw keys `== set(KEEP_COLUMNS) | {"attributes"}`; the attributes have no `src.addr`, `http.host`, `user_agent.name`, `connection.id`, `request.id`, `agentgateway.user`, `duration`, `http.version`; they keep `lacrel.request_id` and `reason`; and `"cost"` and `"user_agent_name"` are not raw keys
  - `test_identical_duplicate_keys_accepted` (the fixture rows already have them) and `test_conflicting_duplicate_keys_rejected`: `'{"lacrel.tenant":"north","lacrel.tenant":"south"}'` → `EvidenceError` matching `"lacrel.tenant"`
  - `test_tenant_of`: `"north"` → `"north"`; missing → `None`; `""` → `None`
  - `test_scrubs_error_and_lacrel_text`: row 0 with `lacrel.target="a.b@example.org"` and the `error` column `"call 512-555-0100"` → `event.target == "[REDACTED:email]"`, `raw["error"] == "call [REDACTED:phone]"`, raw attribute `lacrel.target` redacted; and `lacrel.denial="x@y.com"` → `policy_ref == "agentgateway:DirectResponse:[REDACTED:email]"`
- [ ] **Step 2: Run and see them fail** (`ModuleNotFoundError: lacrel.collectors.agentgateway`).
- [ ] **Step 3: Implement** the module. `parse_attributes` uses `json.loads(text, object_pairs_hook=...)`, which raises on a repeated key with a different value. `recorded_at` uses `datetime.fromisoformat`, rejects a naive value, then does `.astimezone(UTC).strftime(...)`. Verdict order: 2xx → allow; `reason == "APIKeyAuth"` → deny; `reason == "RateLimit"` → deny; `http_status == 403 and lacrel.denial` → deny; else `n/a`. Wrap every `EvidenceError` as `f"row {id}: {exc}"`.
- [ ] **Step 4: Run the full suite.** Expected: all pass.
- [ ] **Step 5: Commit.** `feat(collect): agentgateway row normalizer`

### Task 3: Read the SQLite log for one partition

**Files:**
- Modify: `src/lacrel/collectors/agentgateway.py`
- Create: `tests/fixtures/agentgateway/schema.sql` (the v1.7.0 `CREATE TABLE request_logs (...)` and `CREATE TABLE request_log_payloads (...)` statements, copied from the Gate 1 DB, no indexes)
- Create: `tests/gateway_db.py`
- Test: `tests/test_agentgateway.py`

**Interfaces:**
- Consumes: Task 2 `normalize`, `parse_attributes`, `tenant_of`, `KEEP_COLUMNS`.
- Produces:
  - `read_db(path: Path, scrubber: Scrubber, tenant: str | None, allow_payload_rows: bool = False) -> tuple[list[tuple[Event, dict]], int]` — the pairs for the partition (`tenant=None` means untenanted), ordered by `id`, plus the count of kept rows with `has_payload = 1`
  - `tests/gateway_db.py: make_db(path: Path, rows: list[dict], payloads: dict[str, str] | None = None) -> Path` — applies `schema.sql` and inserts the rows; `payloads` maps a row id to text put in both `request_log_payloads` content columns
  - `tests/gateway_db.py: FIXTURE_ROWS: list[dict]` (the parsed fixture lines)

- [ ] **Step 1: Write failing tests:**
  - `test_partitions_cover_every_row_once`: the fixture DB; north → 3 events, south → 2, `None` → 1; the union of event_ids has 6 distinct ids
  - `test_north_keeps_its_cross_tenant_deny`: north includes the row-0 event (target `south-model`)
  - `test_empty_tenant_is_untenanted`: row 1 with `lacrel.tenant` set to `""` (both copies) → in `read_db(..., None)`, not in north
  - `test_payload_row_rejected_by_default`: row 1 with `has_payload=1` → `EvidenceError` matching `"has_payload"` for north; south still succeeds
  - `test_payload_row_allowed_gives_same_events`: same DB, `allow_payload_rows=True` → count `1`, and the events equal those from a DB with `has_payload=0` except the raw `has_payload` value
  - `test_payload_table_is_never_read`: `payloads={row1.id: "SENTINEL-PAYLOAD-7f3a"}`, allowed → the sentinel is absent from `repr(pairs)`
  - `test_db_is_opened_read_only`: after `read_db`, the DB file bytes and mtime are unchanged, and no `-wal`/`-journal` file was created
  - `test_path_with_uri_characters`: the DB at `tmp_path / "a ?#b" / "log.db"` reads fine
  - `test_missing_table_and_missing_column`: an empty DB → `EvidenceError` matching `"request_logs"`; a table without `has_payload` → matching `"has_payload"`
  - `test_bad_attributes_names_row`: `attributes_json="[1]"` → `EvidenceError` containing that row's id
- [ ] **Step 2: Run and see them fail** (`read_db` missing).
- [ ] **Step 3: Implement.** Connect with `sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)` and close it in `finally`. Check the columns with `PRAGMA table_info(request_logs)`, which is empty when the table is missing. Then run `SELECT <KEEP_COLUMNS>, attributes_json FROM request_logs ORDER BY id`. For each row: `parse_attributes` → `tenant_of`; skip rows from other partitions; if `has_payload` and not allowed, raise `f"row {id}: has_payload = 1 (gateway is storing request bodies); rerun with --allow-payload-rows if intended"`; then normalize. Wrap `sqlite3.Error` in `EvidenceError(f"cannot read {path}: {exc}")`.
- [ ] **Step 4: Run the full suite.** Expected: all pass.
- [ ] **Step 5: Commit.** `feat(collect): read agentgateway SQLite log per partition`

### Task 4: Store remembers its partition

**Files:**
- Modify: `src/lacrel/store.py`
- Test: `tests/test_store.py` (new)

**Interfaces:**
- Produces:
  - `Store.partition() -> dict | None` (the parsed `partition.json`, or `None` if absent)
  - `Store.add(pairs, partition: dict) -> int`, where `partition` is `{"source": "agentgateway", "tenant": str | None}`
  - `partition.json` bytes = `canonical.event_line(partition)`

- [ ] **Step 1: Write failing tests** (build the pairs with Task 3 `read_db` on the fixture DB):
  - `test_first_collect_writes_partition`: `partition.json` bytes `== b'{"source":"agentgateway","tenant":"north"}\n'`; for `None` it is `b'{"source":"agentgateway","tenant":null}\n'`
  - `test_other_partition_rejected_store_untouched`: north store, then `add(south_pairs, {"source":"agentgateway","tenant":"south"})` → `EvidenceError` matching `"partition"`, and every file's bytes are unchanged
  - `test_empty_collect_still_claims_store`: `add([], north)` → returns 0 and `partition.json` exists
  - `test_recollect_idempotent` and `test_conflicting_duplicate_rejected` (port the two LiteLLM-based tests: edit row 1's `error` column so the raw bytes differ)
- [ ] **Step 2: Run and see them fail.**
- [ ] **Step 3: Implement.** Check the partition before anything else. Write `partition.json` with `_atomic_write`, before the events, only if it is absent. `canonical.event_line` accepts `None` already.
- [ ] **Step 4: Run the full suite.** Expected: the old LiteLLM store/package tests now fail on the `add()` signature. **Ruling:** leave them red only within this task, then fix them in Step 4b.
- [ ] **Step 4b:** Pass `{"source": "litellm", "tenant": None}` in the LiteLLM helper in `tests/test_store_package.py` and in `cli.collect`, so the suite is green again. Tasks 5 and 6 replace both.
- [ ] **Step 5: Commit.** `feat(store): record and enforce the store partition`

### Task 5: Package states partition and digest coverage; agentgateway goldens

**Files:**
- Modify: `src/lacrel/readme.py`, `src/lacrel/package.py`
- Rewrite: `tests/test_store_package.py` (agentgateway only)
- Delete: `tests/golden/longhorn-m1-20261123-0d41c9aa/`
- Create: `tests/golden/{north,south,untenanted}/longhorn-m1-20261123-<tip8>/` (generated with `UPDATE_GOLDEN=1`)

**Interfaces:**
- Consumes: `Store.partition()`, `read_db`, `make_db`.
- Produces: `readme.render(*, name, date, tip, data_class, events, has_mappings, signer, partition: dict)`.

README.txt copy. Insert these two lines right after `Data class: {data_class}`:

```text
Partition: {partition_text}
Digest coverage: input digests: {n_in} of {n} events; output digests: {n_out} of {n}
```

`partition_text` = `tenant <name>`, or `untenanted: gateway-level refusals` when the tenant is `None`. `n_in` / `n_out` = the count of events with a non-empty digest.

- [ ] **Step 1: Rewrite `tests/test_store_package.py`.**
  - `collect(store_dir, tenant)` uses `read_db` on a `make_db` fixture DB plus `Store.add(..., {"source": "agentgateway", "tenant": tenant})`.
  - `make_package(tmp_path, tenant, sub="a")` builds with the golden args.
  - Port: layout (north: 3 raw/agentgateway files, 1 raw/trace file), integrity, manifest catching an edit plus an extra file, mappings, existing target, bad args, store tamper, two runs byte-identical.
  - New: `test_readme_states_partition_and_coverage` (north README contains `Partition: tenant north` and `Digest coverage: input digests: 0 of 3 events; output digests: 0 of 3`; untenanted contains `Partition: untenanted: gateway-level refusals`); `test_package_requires_partition` (delete `partition.json` → `EvidenceError` matching `"partition"`); `test_partition_json_not_in_package`.
  - `test_golden` parametrized over `north`, `south`, `None`→`untenanted`, comparing against `GOLDEN / <label>`. `UPDATE_GOLDEN=1` replaces only that label's directory.
- [ ] **Step 2: Run and see the new tests fail** (README lines missing; goldens missing).
- [ ] **Step 3: Implement.** `build` reads `Store(store).partition()` and raises `EvidenceError(f"store {store} has no partition.json; run collect into it first")` when it is `None`, then passes it to `render`.
- [ ] **Step 4: Generate the goldens**: delete the old golden dir, then run `UPDATE_GOLDEN=1 pytest -q tests/test_store_package.py -k golden`, then a plain run. Check the generated north README by eye: 3 events across 1 run, `2026-11-25T22:43:14Z` to `2026-11-25T22:43:14Z`, both new lines. Check that `raw/trace/*.json` for north lists `models: ["north-model","south-model"]`, and that the untenanted one lists `models: []`.
- [ ] **Step 5: Run the full suite.** Expected: all pass, including `test_litellm.py` and `test_cli.py`, which still use LiteLLM until Task 6.
- [ ] **Step 6: Commit.** `feat(package): partition and digest coverage in README; agentgateway goldens`

### Task 6: CLI switches to agentgateway; LiteLLM removed

**Files:**
- Modify: `src/lacrel/cli.py`
- Rewrite: `tests/test_cli.py`
- Delete: `src/lacrel/collectors/litellm.py`, `src/lacrel/litellm_hook.py`, `tests/test_litellm.py`, `tests/fixtures/litellm/`, `scripts/make_litellm_fixture.py` (and `scripts/` if empty)

**Interfaces:**
- Consumes: `read_db`, `Store.add(pairs, partition)`.
- Produces: `lacrel collect --source agentgateway --db PATH --store DIR (--tenant NAME | --untenanted) [--allow-payload-rows] [--scrub-patterns FILE]`. On success it prints `"{added} new events in {store}"` to stdout. With payload rows it prints `warning: {n} rows had request bodies captured by the gateway (has_payload = 1); lacrel did not read them` to stderr.

- [ ] **Step 1: Rewrite `tests/test_cli.py`** (a fixture DB via `make_db`):
  - `test_collect_then_package` (north → `"3 new events"`)
  - `test_date_from_source_date_epoch` and `test_sign_requires_signer_identity` and `test_failed_signing_removes_the_package` (ported)
  - `test_data_error_exits_1_with_one_line` (a DB with no `request_logs` table)
  - Usage errors exit 2: `--source litellm`; neither `--tenant` nor `--untenanted`; both; `--tenant ""`; a positional LOG argument; `--digest-only`
  - `test_payload_rows_need_flag` (exit 1 without; with the flag, exit 0 and stderr has exactly one line starting `warning: 1 rows`)
  - `test_store_reused_with_other_tenant_exits_1_and_is_intact`
  - `test_every_row_lands_in_exactly_one_store` (three collects through the CLI; 3 + 2 + 1 lines; the event_id sets are disjoint; each store's events all carry that partition's tenant in the raw `attributes["lacrel.tenant"]`, or no tenant for untenanted)
- [ ] **Step 2: Run and see them fail.**
- [ ] **Step 3: Implement.** In `cli.py`: `--source` is `click.Choice(["agentgateway"])`. `--db` uses `click.Path(exists=True, dir_okay=False, path_type=Path)`. The `--tenant` / `--untenanted` exclusivity check raises `click.UsageError`. Remove `--digest-only` and the LOG argument. Delete the LiteLLM files.
- [ ] **Step 4: Run the full suite and `grep -rni litellm src tests`.** Expected: all pass. The grep finds only the schema literal and `tests/fixtures/m0` (M0 data).
- [ ] **Step 5: Commit.** `feat(cli)!: collect from agentgateway; remove the LiteLLM collector`

### Task 7: Example gateway config and docs

**Files:**
- Create: `examples/agentgateway/lacrel-logging.yaml`
- Rewrite: `README.md` (quick start for agentgateway), edit `CONTRIBUTING.md` (drop the fixture-script paragraph; say where the fixture rows came from: a Gate 1 run, fictional data)
- Test: `tests/test_examples.py`

- [ ] **Step 1: Write a failing test** `test_logging_example_sets_each_field_once`. It reads the YAML as text. Each of `lacrel.actor`, `lacrel.tenant`, `lacrel.target`, `lacrel.denial`, `lacrel.run_id`, `lacrel.request_id` appears exactly once as a key, the file contains `llm: metadata`, and it contains no `accessLog:` block with `add:` above the `database:` block. In practice: assert that `"add:"` occurs once. No YAML dependency.
- [ ] **Step 2: Run and see it fail.**
- [ ] **Step 3: Write the YAML.** It holds `frontendPolicies.accessLog.database: {llm: metadata, add: {…the six CEL fields from the Gate 1 config…}}`, with a header comment: agentgateway v1.7.0; set `apiKey` metadata `name` and `tenant` per key; set `config.database.url` and `config.logging.database.url`; do not also add the fields under `accessLog.add`. Then rewrite README.md:
  - status pre-release M1
  - install
  - gateway setup (point at the example)
  - one `collect` per tenant plus `--untenanted`
  - `package`
  - what `has_payload` means
  - verification pointer (README.txt in each package)
  - Keep the security and licensing sections from the current README.
- [ ] **Step 4: Run the full suite.** Run `trunk check --no-fix` on the changed markdown/yaml. Expected: pass.
- [ ] **Step 5: Commit.** `docs: agentgateway logging example and quick start`

### Task 8: Port the Betterleaks checksum check

**Files** (copy from agent-evidence `main`; the code is identical there):
- Create: `.trunk/scripts/verify-betterleaks.sh`, `.trunk/betterleaks.sha256`
- Modify: `.trunk/scripts/check-commit.sh`, `.trunk/scripts/check-push.sh`, `.trunk/scripts/bootstrap-checks.sh` (one line each, the same position as in the sibling repo)
- Modify: `.trunk/.gitignore` (`!betterleaks.sha256`), `.trunk/README.md` (checksum paragraph and corrected policy sentence)
- Modify: `.trunk/tests/test_hook_regressions.py`, `.trunk/tests/test_commit_checks.py` (the scanner pin, stubs, and the three tampered-scanner tests)
- Modify: `.github/workflows/ci.yml` (`checks` job: `- run: bash .trunk/scripts/verify-betterleaks.sh` after `trunk install --ci`)

- [ ] **Step 1: Copy the three tampered-scanner tests and the test fixtures first.** Run `pytest -q .trunk/tests`. Expected: the 3 new tests fail.
- [ ] **Step 2: Copy the script, checksum file and hook lines.** Confirm that lacrel's `trunk.yaml` pins the same Betterleaks version as agent-evidence. If it differs, recompute the checksums from the release binaries.
- [ ] **Step 3: Run `pytest -q .trunk/tests` and `bash .trunk/scripts/verify-betterleaks.sh`.** Expected: all pass, and the script exits 0 on the real binary.
- [ ] **Step 4: Commit.** `fix(checks): pin Betterleaks binary checksum`

## Done when

- The full suite and `.trunk/tests` are green on `m1-agentgateway`, and every commit there is signed (`git log --show-signature`).
- `grep -rni litellm src` finds only the schema literal.
- Nothing has been pushed. `git status -sb` shows no upstream for the branch.
