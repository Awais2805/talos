# Overnight build — what changed, and what to decide

Branch `worktree-phase0-fusion-explain`, 11 commits `fd30029`→`c30c889`.
**478 passed / 6 skipped** on master's suite; **123 new tests** on the branch.
The 6 skips are torch — every behavioural change below is covered by non-torch
tests where the code allows, and is otherwise **unexecuted**.

---

## 1. The headline: the paper was not being followed

Two audits against Eslami & Hamouda found defects nothing had reached before.
The largest:

**TabCL's core mechanism was absent.** Algorithm 2 line 1 (bootstrap a
classifier on `D_s`) and lines 4–5 (periodically freeze the encoder, probe it on
`D_s`, reclassify `D_l`) were not implemented. `refresh_every: 10` was declared
and never read. So `c_i` — the class that conditions Eq. 4's replacement — was
**the argmax of a randomly initialised, never-trained head**. Replacements were
drawn from arbitrary buckets rather than from the class manifold, which is the
entire TabCL principle. Now implemented; `D_s` is resolved before pretraining so
both steps have something to fit.

**Eq. 4 replaced matrix columns, not features.** `d` in the paper counts
features; the code used the vectorised width. A replacement could land inside a
one-hot block and leave two 1.0s or an all-zero block, and Π_G only repairs
continuous identities — so an invalid encoding reached the encoder intact.

**Eq. 2 was not an L1 norm.** `mean_log_square` is a different quantity, so
Table VII's φ = 0.5 was scaling something it was never tuned against. `l1` is
now the default; log-square remains, marked ADAPTED. φ is per-constraint, as the
equation writes it.

**Dropout silently stopped applying.** `.train()` was set per *epoch*, outside
the batch loop, while TabCL's loss calls `predict_proba`, which puts the encoder
into `eval()`. From batch 2 of every epoch, Table VII's dropout 0.10 did nothing
to the encoder. The heads were unaffected, so encoder and heads trained under
different regimes.

Also fixed: the reservoir was recency-biased rather than uniform (survival
decayed as `(S/(S+B))^t`, and batches arrive in table order, so the marginal
skewed toward the tail of the table) — replaced with Algorithm R; Π_G rewrote
rows nothing had touched and ignored the applicability rule the AE already
honours; `weight_decay` was declared and dropped, so `tabcl` v2 differed from
its v1 only by feature set; and CL weights were zipped against uids from a
*separate* scan, where a duplicate uid would misassign every weight after it.

**What this means for the diagnosis.** The 99.98% `fused ≡ tabcl` result was
attributed to the AE being under-trained. That remains true and `ae` v2 fixes
it. But TabCL was also not doing what the paper describes, so **neither branch
was a faithful implementation** when that number was measured. The Phase 0
baseline is a baseline of the old code, not of the paper.

---

## 2. Design choices I made without asking

Flagged because you would reasonably have wanted a say.

1. **Domain AUC is computed as the Mann-Whitney U statistic in SQL, not by
   fitting a logistic regression per feature.** A univariate logreg is monotone
   in its single input, so its AUC is *identical* to the feature's own AUC as a
   ranker. Same number, exact rather than optimised, no sklearn, scales to 64M
   rows. The vault says "train a logreg per feature"; this is that, computed
   rather than fitted.
2. **Categoricals are scored by target encoding** (`P(domain | value)`) before
   the AUC, since a category has no order. That is what a univariate model on
   its one-hot expansion would learn.
3. **The "worst domain" decides a feature's leak score** — `max` over
   one-vs-rest AUCs, not the mean. A feature that gives one domain away is
   unusable however well it hides the rest.
4. **Bootstrap/refresh hyperparameters are ours** — `bootstrap_epochs: 20`,
   `probe_epochs: 10`, `refresh_tolerance: 0.01`, `max_refresh_rounds: 10`. The
   paper specifies all four mechanisms and publishes none of their values.
5. **`tabcl`'s `latent_dim: 128` was cited as Table VII and is not** — that
   row is filled only in the Autoencoder column. Corrected to NOT PUBLISHED in
   the declaration; 128 is kept because equal capacity is what Eq. 17 needs.
6. **The relevance cut is the median of measured features.** Self-calibrating,
   so no absolute number needs defending — but it means a feature's verdict
   depends on its neighbours.
7. **Only `drop` leaves schema v1. `hold` stays in.** By definition: the
   post-training stage is what decides HELD features.
8. **`residual_norm` defaults to `l1`.** More paper-faithful, but on byte-scale
   residuals the L1 term may dominate the reconstruction loss. This is the
   change most likely to need reverting after the first real run.

---

## 3. What to decide tomorrow

**D1 — standardisation constants.** Still unset in `conn.yaml`, deliberately.
`talos screen` produces the evidence (`skewness`, `max/p99` before and after
`log1p`, per feature and per class). Fill `centre`/`scale` from it. Declared,
never fitted.

**The pretraining budget.** You chose "get a GPU box". Table VII's 100 epochs
was set on **8,684 flows**; `xdg`'s `d_l` over 2017+2018 is **~54.8M** — about
**55 hours on a T4**, and MLOps has no GPU. This is the one thing that cannot be
solved by code, and it decides whether tomorrow's run is real or a smoke test.

**`C_final` (Eq. 31–34) is still not implemented**, so CL's `label_weight` is
computed faithfully and consumed by nothing. Table XI prices this: SSL without
CL is 91.0 macro-F1, SSL+CL is 96.43. **CL is worth +5.4 points and currently
drives zero.** Layer 1 consuming `label_weight` as `sample_weight` is the fix,
and it is the ML pipeline's first job.

**Algorithm 4 lines 2–3** — the stratified-CV grid search that picks `q`,
`w_min` and `γ` — is not implemented. The code does line 12 (deploy with a
chosen config) using declared settings. Not currently flagged in any report.

---

## 4. What is ready

| command | does | proven |
|---|---|---|
| `talos screen` | 0-variance, missingness, correlation, VIF, D1 evidence; emits a loadable schema | end to end, 2 domains |
| `talos verify` | 8 physical invariants, NaN/Inf, history alphabet | end to end, 2 domains |
| `talos relevance` | MI, domain AUC, keep/drop/HOLD; emits schema v1 | end to end, 2 domains |
| `talos label --explain` | Eq. 17 decision breakdown | end to end, fixtures |

The chain composes: `conn` (44 features) → screen → 13 → relevance →
**schema v1 with 11**, 2 dropped as domain leaks, 1 held. Every drop carries a
reason and its evidence.

`docs/runbook-multi-dataset.md` gives the ordered commands, including why
validity must precede the screen and why the screen must precede D1.

---

## 5. Known limits, stated plainly

- **No behavioural code path has executed.** No torch on this machine, so
  `ae`, `tabcl` and every fix in section 1 are **unrun**. The non-torch
  parts (augmentation units, reservoir, Π_G masking, Eq. 2 reductions) have
  tests; the training loops do not.
- **The arbitrary-pcap path is documented and each stage is proven separately,
  but no capture outside the three CIC datasets has been through it.** Path B on
  an unlabelled capture also needs an audited `D_s` seed, which does not exist
  for one.
- **2019's benign class is 98% contaminated**, so its MI and domain-AUC scores
  will be misleading if it enters selection. It is `role: holdout` for training
  regardless.
- **14 test files are still untracked in git** (7 of the original 21 have since
  been committed). A `git pull` on the box brings the code without them.
