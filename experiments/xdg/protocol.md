# XDG protocol (DRAFT, not locked)

Lock this before the first model result. After locking, a change needs a new version and a reason here.

## Question
Does pooled multi-domain training detect known attack families on an unseen network better than single-domain training?

## Domains
| Domain | Use | Status |
|---|---|---|
| CIC-IDS 2017 | train / leave-out | in lake |
| CIC-IDS 2018 | train / leave-out | in lake; shares a design with 2017, so not an independent testbed |
| CIC-DDoS 2019 | DDoS recall only | in lake; predecessor results already seen, so not a clean final test |
| netem emulator | train / leave-out | chosen as the third network (Awais, 2026-12-24); not captured |
| Sealed final domain | scored once | {{FINAL_DOMAIN}} |

A new domain is admitted only after it passes the audit in `docs/data-contract.md`.

## Families
`core-5`: benign, ddos, dos, brute_force, botnet. A family counts in a split only if train and test domains both contain it.
Coverage table per domain: {{FAMILY_COVERAGE}}

## Tracks (report separately, never mixed)
1. **Zero-shot:** nothing from the target network is used, threshold included.
2. **Local-benign:** target benign traffic may set the threshold and join training. No target attack labels.

## Splits
- Single-domain versus pooled, leave one domain out.
- Model selection uses training domains only. The held-out domain never tunes anything.
- Threshold for each operating point comes from held-out benign of the training domains (track 1) or target benign kept apart from scoring (track 2).

## Metrics
Recall at 1% and 0.1% FPR per family, the FPR actually achieved on the target, alerts per day, ROC-AUC. Confidence intervals by resampling captures or time blocks, not single flows.

## Pass mark (Awais, 2026-12-22)
**Baseline, decides pass or fail:** at 1% FPR, pooled training has higher per-family recall on unseen domains than the best single-domain model, with intervals.
**Target, reported but not gating:** 0% FP. Report recall with no false positives on calibration benign, the false positives then seen on the unseen domain, and its benign count N (zero out of N only shows the rate is below about 3/N).
Recall at 0.1% FPR is also reported.

## Counting rules (2026-12-24)
- **Minimum evidence:** a family needs at least 10 time blocks (10 minutes each, per capture) in the test domain for a pass or fail. Below that the outcome is inconclusive, because one flood is one event however many flows it has.
- **Failed attempts:** attack flows that needed a payload and sent none (`label_executed` false) are left out of training and scoring, and counted in the report. `--keep-attempts` is a separate comparison, never mixed in.
- **Domain balance:** in pooled training each network carries equal weight by default. `none` is a reported comparison.
- **Unmeasurable FPR:** no pass or fail on a domain whose benign traffic is not verified clean. CIC-DDoS 2019 gives DDoS recall only.
Thresholds are set on calibration benign (training domains in track 1, separate target benign in track 2), never on the scored flows.

## Baselines
XGBoost and Random Forest. A benign-only anomaly detector as a comparator in track 2.
