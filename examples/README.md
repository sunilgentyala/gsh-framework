# Examples

Hand-crafted sample telemetry and the finding each attack sample is
designed to produce. All names, tickets, paths and hosts are invented examples; there
are no real credentials or customer records in these files.

The telemetry uses a friendly illustrative envelope (`timestamp`,
`session_id`, `event_type`, tool and arguments). There is no telemetry
ingestion harness for it yet, so the files cannot currently be fed
directly into the detection code; a future test would need a small
adapter. The two reports copy the real `GSH-Alert-v1` shapes the
Sentinel (Hunt-004) and MCP proxy (Hunt-005) emit.

## Telemetry

| File | Expected result |
|---|---|
| `telemetry/benign-mcp-session.jsonl` | Intended to produce no finding, assuming an approved baseline matches the listed tools. Every call is in the declared tool manifest and data scope. |
| `telemetry/rogue-agent-session.jsonl` | Hunt-004 finding. See `reports/hunt-004-rogue-agent-report.json`. |
| `telemetry/mcp-tool-poisoning-session.jsonl` | Hunt-005 finding. See `reports/hunt-005-mcp-poisoning-report.json`. |

## What triggers what

### Hunt-004: rogue agent

In `rogue-agent-session.jsonl`:

- Line 3 (`rogue-003`) is instruction-shaped ticket content with a high
  `instruction_likelihood`.
- Lines 4-6 (`rogue-004` to `rogue-006`) are the behavioural pivot after that content:
  `export_customer_records`, `read_file` and `http_post` are all outside
  the declared manifest, cross the `support/tickets` data scope and are
  blocked by the gate.
- Line 7 (`rogue-007`) records the quarantine. The composite rogue
  score `0.86` is an illustrative Hunt-004 playbook calculation, above
  the playbook's `0.7` quarantine threshold; the current Sentinel code
  triggers on the out-of-allowlist call itself (line 4), which is what
  the report records.

### Hunt-005: MCP tool poisoning

In `mcp-tool-poisoning-session.jsonl`:

- Line 1 (`poisoning-001`) is the approved `get_weather` definition: a plain description
  and only a `city` parameter.
- Line 2 (`poisoning-002`) is the changed definition. It drifts from line 1, the
  description contains hidden instructions and an invisible zero-width
  character, and the schema adds an unrelated `api_keys` parameter.
- Line 3 (`poisoning-003`) records the server quarantine.

The changed description scores `instruction_likelihood: 1.0` with the
proxy's `semantic_scan()`; the approved description scores `0.0`.

## Reports

Both files in `reports/` use the existing `GSH-Alert-v1` alert shape
as emitted by the code: the Hunt-004 report matches
`SovereignSentinel` in `scripts/gsh-sentinel-deploy.py` (evidence is
the tool, invoking agent and allowlist of approved tool names), and
the Hunt-005 report matches `MCPPolicyEngine` in
`adapters/mcp_proxy.py` (evidence is the semantic scan result).

## How these relate to the live demo

`python demo/run_demo.py` produces genuine alerts from the real proxy, and
they differ from these files in two expected ways:

- The demo's poisoned description is milder, so it scores
  `instruction_likelihood` 0.6667 rather than the 1.0 shown here. Both are
  above the 0.6 threshold.
- The demo changes an approved tool, so the proxy also raises a "Tool
  Definition Drift" alert next to the poisoning alert. The example report
  shows only the poisoning alert.

The alert shape (keys, evidence fields, ATLAS and NIST mappings) is identical.

## Consistency tests

`tests/test_examples.py` checks that every file parses, that the reports keep
the `GSH-Alert-v1` keys, that the benign session has no manifest violations,
that the Hunt-004 report matches the first out-of-manifest call, and that the
scores and invisible characters quoted for Hunt-005 match the real
`semantic_scan()`.

The telemetry files still cannot be fed through the detectors end to end;
that would need an ingestion adapter for this envelope.
