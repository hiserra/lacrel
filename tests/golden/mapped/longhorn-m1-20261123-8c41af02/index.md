# Control index - longhorn-m1

Data class: fictional-demo
Partition: tenant north
Events: 3 across 1 run, 2026-11-25T22:43:14Z to 2026-11-25T22:43:14Z
Digest coverage: input digests: 0 of 3 events; output digests: 0 of 3

This index counts, for each control, the recorded events that are evidence
for it; the event IDs are in index.json. It is built from the mapping files
in mappings/. Control mappings marked illustrative are starter skeletons whose wording has not been checked against the primary source. Not legal advice.

## Controls

| Framework | Control | Status | Events |
| --- | --- | --- | --- |
| Demo Privacy Framework | DP-1 Cross-tenant model use is refused | checked | 1 |
| Demo Privacy Framework | DP-2 Tool calls are logged | checked | 0 |
| Demo Security Framework | DS-1 Every model call is logged | illustrative | 3 |
| Demo Security Framework | DS-2 Refused calls are recorded with a reason | illustrative | 2 |

## Runs

| Run | First event | Last event | Events | Verdicts |
| --- | --- | --- | --- | --- |
| `lacrel-val-run-fa15a282-b47a-4c04-8e92-bd3f928fc82d` | 2026-11-25T22:43:14Z | 2026-11-25T22:43:14Z | 3 | 1 allow, 2 deny |

## Refused and escalated calls

- 2026-11-25T22:43:14Z deny `south-model`: `agentgateway:DirectResponse:model_not_allowed` (run `lacrel-val-run-fa15a282-b47a-4c04-8e92-bd3f928fc82d`)
- 2026-11-25T22:43:14Z deny (no model): `agentgateway:RateLimit` (run `lacrel-val-run-fa15a282-b47a-4c04-8e92-bd3f928fc82d`)

## Events with no mapped control

None.
