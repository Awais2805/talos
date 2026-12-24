# Data contract (DRAFT)

What a flow table must satisfy before training or scoring may read it.

## Schema
- One extractor and version for every domain: Zeek 8.2.1 `conn` logs.
- Features come from `data/feature/features/conn.yaml`. The committed `conn-screened.yaml` is from synthetic data and must be regenerated on real data.
- Never features: IP addresses, ports, timestamps, flow ids, capture or dataset names.
- Carried but not fed to the model: domain, capture, time, family, label source.

## Rows
- Deduplicated. Rows that cannot be real flows are excluded and counted.
- Label provenance recorded; uncertain windows quarantined, not called benign (`docs/label_evidence.md`).

## Audit before a domain is admitted
1. Family coverage: which `core-5` families, how many flows, how many distinct captures.
2. Label check: a hand-checked sample per family, kept only for testing. CIC 2017/2018 compared with published label corrections.
3. Shortcut check: single features that separate attack from benign almost perfectly, and near-identical repeated flows.
4. Domain probe: features that identify the dataset.
5. Licence and source recorded.

Result: admit, admit with exclusions, or reject, with the reason.
