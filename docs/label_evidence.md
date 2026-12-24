# Label evidence

Cited by section ID from manifest quarantine/rule justifications, so a claim in
a `.yaml` comment has somewhere to point rather than asserting a number inline
with no way to check it later. As of 2026-08-18 there is exactly **one**
citation anywhere in the codebase
(`src/talos/data/labelling/schedule/manifests/cic-ddos-2019.yaml:89`, "Evidence:
`docs/label_evidence.md` B3") — this file exists to answer it, not to
pre-populate a scheme. Add a section here (next letter/number) the next time a
manifest cites one that doesn't exist yet; do not invent sections speculatively.

---

## B3 — CIC-DDoS-2019's inter-window gaps are not benign

Cited from `cic-ddos-2019.yaml`'s `inter_window_residue` quarantine
justification, which quarantines the traffic between every pair of consecutive
scheduled attack windows rather than accepting the closed-world default
(unmatched = benign). The claim: that traffic is disproportionately
victim-directed flood residue, not genuine background activity, so labelling
it benign would fabricate a class out of an attack's tail.

**Measured** (from the manifest's own inline arithmetic, transcribed here so
the citation has a fixed target rather than living only in a YAML comment that
could drift):

- The worst single gap — MSSQL's end (11:45) to NetBIOS's start (11:50) on day
  2 — holds **556,201 flows**, **81.6%** of every benign-labelled flow in the
  dataset, of which **99.8%** touch the scheduled victim IP (`192.168.50.1`).
  That is roughly **139,000 flows/minute** against a genuine benign baseline
  of roughly **70 flows/minute** measured outside any gap or window — a
  ~2,000x rate difference, not a plausible reading of "quiet background
  traffic between attacks."
- Across both days, the eleven inter-window gaps together hold roughly
  **613,000 flows** — about **90%** of everything the closed-world assumption
  would otherwise call benign in this dataset.
- The genuine benign baseline is not inside any gap: it is the traffic before
  the first scheduled attack and after the last one on each day, plus the
  roughly **65,600 flows** with a measurable `resp_bytes_per_pkt` (a real
  response, as opposed to a one-sided flood attempt) found scattered through
  the schedule.

**Why quarantine rather than either label.** Calling the gap traffic `benign`
manufactures a class out of attack residue the schedule itself doesn't cover.
Calling it the neighbouring attack class's `ddos` asserts an attribution the
source (CIC's published time table) does not make — the schedule says nothing
about what happens between its windows. Declining to answer — `label_quality =
uncertain`, excluded from training and evaluation pools, kept in the written
table with the label the closed-world default still assigns it — is the only
reading the evidence supports without inventing one the source doesn't.

**Provenance of the numbers above:** transcribed from the manifest file's own
`inter_window_residue` YAML anchor at the citation date; not independently
re-measured by the session that wrote this file. If re-verifying, re-run
`talos label --dataset cic-ddos-2019 --no-write` and compare the per-gap flow
counts and victim-share against the figures here — a mismatch means either the
schedule or this evidence has drifted and needs reconciling, not that one of
the two numbers should be trusted by default.
