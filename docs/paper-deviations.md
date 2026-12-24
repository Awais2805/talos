# Deviations from Eslami & Hamouda (arXiv:2509.23522)

The canonical index. A deviation not listed here is a defect, not a decision.

Status is one of **VERBATIM** (no deviation), **ADAPTED** (deliberate, with the
reason), or **OPEN** (known and unresolved).

---

## Algorithm 1 — Autoencoder

| Element | Status | Detail |
|---|---|---|
| Eq. 1 mixed reconstruction | VERBATIM | `MSE(x_cont)` + `CE(x_cat)`, summed with no scalar between them. Every column is scored by exactly one term. |
| Missingness flags | ADAPTED | The paper has no missingness concept — its corpus is NetFlow with complete records. Ours are `0/1` fields, so they are scored by the CE term as two-class categoricals ("each field modeled with an appropriate softmax"), not by the squared error meant for continuous attributes. |
| Eq. 2 norm | VERBATIM | L1, mean-reduced over applicable rows. Mean rather than sum so the term does not scale with batch size. |
| Eq. 2 evaluation space | ADAPTED, **load-bearing** | Residuals are computed in **original units**, undoing `log1p`/standardisation first. Required for correctness: in log space `a = b/c` becomes a *difference*, so scoring `â − b̂/ĉ` penalises correct reconstructions (1000 B / 10 s = 100 B/s reads as residual 0 undone, ~1.74 in log space). Pinned by `test_a_valid_flow_has_zero_constraint_residual`. |
| Eq. 2 `φ_m` | **OPEN** | Consequence of the row above: residuals are `O(1e5)` while reconstruction is `O(1)`. `φ` is exactly the knob for this — Eq. 2 makes it per-constraint and Table IV tunes it by grid search — but Table VII's `φ = 0.5` was tuned against standardised, **unlogged** features and does not transfer. **0.5 is a placeholder and must be re-derived from measured residual magnitudes before any result is quoted.** |
| `x̂` clamped to `[-1, 50]` before residuals | ADAPTED | Numerical guard: `expm1` of a large reconstruction overflows and turns the whole batch to NaN. Counted, never silent (D2c). |
| Alg. 1 line 7, "replace D" | ADAPTED | The decoder is kept, not discarded. `recon_error` is a per-row anomaly signal the audit page consumes, and it is derived from the decoder. |
| Alg. 1 lines 8–9 freeze/unfreeze | VERBATIM | Head trained with the encoder frozen, then both jointly. |
| Eq. 3 fine-tuning loss | VERBATIM (primary) | `ae` / `tabcl` use plain unweighted cross-entropy. An audited `D_s` is near-balanced by construction — `CandidateSelector` draws per class up to a floor — so the inverse-frequency weighting that once compensated for an unaudited, ~80%-benign `D_s` is unnecessary when the audit gate is honoured. The weighted comparison arm is a `--method-file` override of `class_weighting` alone and differs in exactly one setting; see `docs/method-versions.md`. |
| Alg. 1 line 10 pseudo-labelling | VERBATIM | `argmax C(E(x))`. |
| Table VII hyperparameters | VERBATIM | latent 128, (256,128,64), dropout 0.10, lr 5e-4, batch 128, epochs 100, weight decay 1e-5. |

## Algorithm 2 — TabCL

| Element | Status | Detail |
|---|---|---|
| Line 1, bootstrap "light classifier" | ADAPTED | Table VII has no bootstrap column. Its *Confident Learning* column is the published architecture for the paper's other "simple classifier" role, so that is used — (128, 64), dropout 0.20, lr 1e-3, batch 64, 30 epochs — rather than an invented one. Deliberately **not** the main classifier's (256,128,64), which would memorise a `D_s` of a few thousand rows and poison `c_i` for the whole first span. |
| Line 5, refresh probe | VERBATIM | Encoder frozen, probe fitted on `D_s` embeddings, `D_l` reclassified. |
| Line 5, stopping rule | VERBATIM | Label-change fraction measured over **`D_l`**, matched by `uid` because a scan has no order guarantee, counted in DuckDB so a 54M-row pool never becomes a Python object. Measuring it on `D_s` — as it first did — measures the probe's fit to its own training set, which collapses toward zero regardless of whether pseudo-labels have settled, and would stop refreshing early. |
| Line 5, tolerance & round cap | ADAPTED | The paper names both mechanisms and publishes neither value. `refresh_tolerance: 0.01`, `max_refresh_rounds: 10` are ours. |
| Eq. 4, `⌈rd⌉` and `d` | VERBATIM | `d` counts declared **features** — a one-hot block or a numeric with its indicator moves whole. Using matrix width would split a block into two 1.0s or none, and Π_G repairs only continuous identities. |
| Eq. 4, "preferably minimal overlap" | VERBATIM | `2k` distinct units drawn once and halved, so overlap is exactly zero whenever `2k ≤ d` (with `r=0.15` and ~44 units, 14 ≤ 44). Falls back to independent draws where no disjoint pair exists. |
| Eq. 4, `P(x[j] \| ỹ = c_i)` | ADAPTED | An exact marginal over tens of millions of rows is unstorable; a bounded per-class reservoir maintained by **Algorithm R** estimates it. The declared size is the sample size. Naive subsample-on-overflow was recency-biased — survival decaying as `(S/(S+B))^t` with batches arriving in table order. |
| Eq. 5, others copied from anchor | VERBATIM | |
| Eq. 6, Π_G | ADAPTED, sanctioned | The paper's own "single-pass update for ratio/sum identities" rather than the argmin form. Applied in **original units** for the same reason as Eq. 2 — in log space a ratio is a difference. Applicability masks a zero denominator, an imputed operand, and rows where nothing in the relation moved. |
| Eq. 7–8, NT-Xent | VERBATIM | Cosine similarity, temperature, self excluded from the denominator. |
| Eq. 9–10, symmetric per head | VERBATIM | Both directions, `1/(2N)` prefactor via the mean over 2N rows. |
| Eq. 11, convex mixing | VERBATIM | `λ·L_cont + (1−λ)·L_cat`. |
| Dual heads read the full latent | VERBATIM | §IV-C-2 specialises by temperature, not by slicing `z`. |
| Line 12, discard projectors | ADAPTED | Heads are excluded from the fine-tuning loss (functionally discarded) but still checkpointed. |
| `latent_dim: 128` | ADAPTED | Table VII's *Latent dimension* row is filled only in the Autoencoder column. `tabcl` cited it as published; it is ours, chosen so both branches have equal capacity — which is what Eq. 17's confidence comparison requires. |
| Encoder dropout during pretraining | *(fixed defect, not a deviation)* | `.train()` was set per epoch while the loss calls `predict_proba`, which returns the encoder to `eval()`. From batch 2 onward Table VII's dropout stopped applying to the encoder while the heads kept theirs. Now set per batch. |

## Algorithm 3 — Fusion (Eq. 12–17)

| Element | Status | Detail |
|---|---|---|
| Eq. 12–13 argmax per branch | VERBATIM | |
| Eq. 14 confidence, Eq. 15–16 margin | VERBATIM in value, ADAPTED in staging | Computed by each **branch** at labelling time and persisted, not recomputed at fusion. Same numbers, and it is what lets `--explain` reconstruct the decision without rerunning models. |
| Eq. 17, the five-line rule | VERBATIM | Including `>=` on the margin line, so the first-declared input takes an exact tie. |
| Branch comparability | ADDED GUARD | The paper assumes one pipeline, so it never states this. `_check_inputs_agree` refuses fusion when the two declarations differ on `features`, `pools` or `vectoriser`: Eq. 17 decides by comparing one branch's confidence with the other's, which says nothing when the models saw different columns. Checked from the declarations because the feature set is folded into `method_sha` and cannot be read back out. |
| NULL confidence | *(instrumented, not changed)* | A NULL makes both `>` tests NULL, so Eq. 17 skips them and the margin line decides — indistinguishable from an exact tie in the counts alone. `--explain`'s `margin_line_causes` separates them. |

## Algorithm 4 — Confident Learning (Eq. 18–34)

| Element | Status | Detail |
|---|---|---|
| Eq. 18 F-fold out-of-sample probabilities | VERBATIM | Fresh model per fold; each row scored by one that never saw it. |
| Eq. 19 self-confidence | VERBATIM | |
| Eq. 20 per-class quantile threshold | VERBATIM | The published `⌈q·n_j⌉` order statistic, no interpolation. |
| Eq. 21–23 median, MAD, `σ_j` | VERBATIM | **No 1.4826 consistency constant**, because the paper applies none — it is a scale for the logistic, not an estimate of a normal σ. |
| Eq. 24–26 logistic weight | VERBATIM | |
| Eq. 27 confident joint | VERBATIM | The paper's *soft* column-wise sum. `ConfidentJoint.northcutt` exists only as a cross-check against `cleanlab` and is not used by the pipeline. |
| Eq. 28–30 `ρ_j`, `a_j`, clipped weight | VERBATIM | |
| **Alg. 4 lines 3–10, the `(q, w_min, γ)` search** | **BLOCKED, machinery ready** | Line **11** — *"train `C_final` with weighted SCE"* — sits **inside** this loop, and §V-A selects by that classifier's macro-F1. The objective therefore *is* `C_final`, which Talos places in the ML pipeline. `ConfidentLearning.search` implements the grid with the **scorer injected**, so whoever owns the final classifier supplies the criterion; choosing one here would mean inventing a selection rule the paper does not use. Until then the declared Table VII values (`q=0.70, w_min=0.20, γ=4.0`) are used, and they carry the same transfer caveat as φ. |
| **Eq. 31–33 weighted SCE** | **PROVIDED, UNCALLED** | `symmetric_cross_entropy` is implemented and tested with Table VII's `α=0.3, β=2.0`, because it is paper mathematics rather than a design choice. **Nothing in the labelling stage calls it** — a test asserts that — since Eq. 31 trains `C_final`. |
| **Eq. 34, `C_final` itself** | **OPEN, by design** | Layer 1 is `C_final` by default, consuming `label_weight` as `sample_weight`. Kept modular so layer 2 could take the role instead. Until one does, CL is faithfully computed and drives nothing — Table XI prices that gap at **91.0 → 96.43 macro-F1**. |

---

## Whole-pipeline

| Element | Status | Detail |
|---|---|---|
| Eq. 31–34, `C_final` | **OPEN** | Not implemented. CL computes `label_weight` faithfully and nothing consumes it. Table XI prices the gap: SSL without CL is 91.0 macro-F1, SSL+CL is 96.43. Layer 1 consuming `label_weight` as `sample_weight` is the intended resolution. |
| Alg. 4 lines 2–3, the `q`/`w_min`/`γ` grid search | **OPEN** | Not implemented. The code performs line 12 (deploy with a chosen configuration) using declared settings; nothing selects them by stratified CV on `D_s`. |
| Corpus scale | ADAPTED | The paper's corpora are 8,684 / 538 / 6,439 flows. Ours are 2.1M (2017) and ~62M (2018). Table VII's `epochs: 100` at our `d_l` of ~54.8M is ~55 T4-hours. Not a formula change, but every published hyperparameter was selected at a scale four orders of magnitude smaller. |
| Standardisation statistic | ADAPTED | §IV-A says only that "numeric fields are standardized/normalized" — it names no statistic and does not choose between the two. **z-score (mean and standard deviation) is ours**, as the plain reading of "standardized". Measured, not invented: `talos screen --emit` writes the constants it measured into the generated declaration, and the base `conn.yaml` still ships none. |
| Standardisation space | ADAPTED | Constants are measured and applied in **log1p space** for a `log1p` feature, original units otherwise, because `Numeric.sql` standardises *after* transforming. A consequence of the `log1p` deviation below, not a separate choice. It is also why a mean and a σ are defensible here: the transform is what tames the tail that would otherwise let a handful of rows set them. |
| Row validity | ADDED GUARD | The paper has no equivalent — its corpora are small, clean, self-generated captures. `talos verify`'s 8 invariants exclude physically impossible flows from the training pools (`exclude_invalid: true`), so a near-zero duration dividing a real byte count into ~1e18 B/s neither trains a model nor sets its column's scale. Evidence is gathered per dataset; the predicate is one rule for all of them. Rows are **excluded, never deleted** — the labelled zone stays the whole dataset. |
| Standardisation population | ADAPTED | Constants are measured over rows that pass validity, so the scale describes the population the model actually trains on. `--include-invalid` measures over everything. |
| Feature schema | ADAPTED | The paper uses 24 numeric statistics + a direction indicator, standardised. `conn` is Zeek conn fields with `log1p`, per-letter `history` counts and declared standardisation. Different features, same shape of pipeline. |
| Class imbalance | ADAPTED, unavoidable | The paper's worst class ratio is ~11.7:1. 2017's benign:botnet is ~2,140:1 — roughly 180× beyond anything the architecture was validated against by its authors. |
