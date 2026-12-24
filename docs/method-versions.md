# Method version history

Referenced from six places (`ae/method.yaml`, `tabcl/method.yaml`,
`fused/method.yaml`, `conn.yaml`, `docs/paper-deviations.md`) that dropped their
version suffix in commit `72f0fe7` ("remove versioning from file names") and
pointed here for what the suffix used to distinguish. This file is that record;
it did not exist between `72f0fe7` and 2026-08-18, so every one of those
references dangled until now.

**Why the rename.** `ae-v1`, `tabcl-v1`, `fused-v1`, `conn-v1` all named a
directory/file after a version that never had a sibling — there was no `v2` to
distinguish it from, so the suffix was one more thing to keep in sync (feature
sets pointed at `conn-v1`, methods pointed at `ae-v1`/`tabcl-v1`) for no
information. History moved here instead of a second copy of each file.

---

## `conn-v1` → `conn`, `ae-v1` → `ae`, `tabcl-v1` → `tabcl`, `fused-v1` → `fused`

One commit (`72f0fe7`, 2026-08-18). Not a pure rename — the trigger was a real
defect: the first `ae-v1`/`tabcl-v1` split was not following Eslami & Hamouda
closely enough, and the asymmetry was visible in the numbers (TabCL dominating
the fused branch — see the overnight-review's "the paper was not being
followed" section, and `docs/paper-deviations.md` for the full audit).

| | v1 (`ae-v1`) | v2 (`ae`) |
|---|---|---|
| `features` | `conn-v1` (18 features) | `conn` (44 features — per-letter Zeek history alphabet added) |
| `latent_dim` / `hidden` | 16 / `[128, 64]` | **128 / `[256, 128, 64]`** — Table VII, previously invented smaller |
| `dropout` | not set (0) | **0.10** — Table VII |
| `lr` / `batch` | 0.001 / 65536 | **0.0005 / 128** — Table VII |
| `epochs` | 5 | **100** — Table VII |
| `weight_decay` | not set | **1e-5** — Table VII |
| `residual_weight` | 0.1 | 0.5 (still an open placeholder, see `φ_m` in `paper-deviations.md`) |
| `residual_norm` (Eq. 2) | mean-log-square (not L1) | **`l1`** — the paper's actual norm |
| `class_weighting` | n/a (didn't exist) | `false` — Eq. 3 is unweighted; see below |

| | v1 (`tabcl-v1`) | v2 (`tabcl`) |
|---|---|---|
| `features` | `conn-v1` | `conn` |
| `weight_decay` | declared, **silently dropped** by `train()` | **1e-5**, now actually applied (Table VII lists it for both branches) |
| Algorithm 2 lines 1, 4–5 (bootstrap + periodic refresh) | declared (`refresh_every: 10`) but **not implemented** — `c_i` was the argmax of an untrained head | implemented: `_bootstrap` (line 1), `_refresh`/`_reclassify` (lines 4–5), stopping rule measured over `D_l` not `D_s` |
| Eq. 4 replacement unit | matrix **column** | declared **feature** (`d` in the paper) — a one-hot block moves whole |
| reservoir sampling | recency-biased subsample-on-overflow | Algorithm R (uniform) |
| Π_G (Eq. 6) | rewrote rows nothing had touched | applicability-masked, same rule the AE already honours |
| `class_weighting` | n/a | `false`, matches `ae` |

`fused-v1` → `fused`: same `features: conn-v1` → `conn` move, `inputs:
[ae-v1, tabcl-v1]` → `[ae, tabcl]`. Also newly documented (not a behaviour
change): the CV classifier at Eq. 18 is Table VII's *Confident Learning*
column, not its *Final Classifier* column — the two are easy to conflate and
only one exists in this codebase (`C_final`/Eq. 31–34 is open, see
`paper-deviations.md`).

Sibling renames in the same commit, same reasoning, no `vN` history to record
because there was only ever one version: `pools/2017-audit-v1.yaml` →
`2017-audit.yaml`, `pools/xdg-v3.yaml` → `xdg.yaml`, `experiments/xdg-v3/` →
`experiments/xdg/`.

---

## The weighted/unweighted `class_weighting` comparison arm

`ae`/`tabcl` v2 default `class_weighting: false` — Eq. 3 is plain unweighted
cross-entropy, and an audited `D_s` (gate 17, `docs/talos-labelling-build-log`
DH.1–DH.3) is near-balanced by construction, so the inverse-frequency weighting
that once compensated for an *unaudited*, ~80%-benign `D_s` is no longer needed
for the primary run.

The "one-key override" `paper-deviations.md` and the method files point to is
**not a shipped file** — no `ae-weighted/method.yaml` exists yet. To reproduce
the weighted comparison arm referenced in those comments, copy the relevant
`method.yaml`, set `class_weighting: true`, and pass it via `--method-file`.
This was DH.11–DH.13's finding in the build log: at 2017's ~2,140:1 benign:botnet
ratio (vs. the paper's own worst case of ~11.7:1), naive inverse-frequency
weighting over-corrects to massive rare-class over-prediction rather than
fixing the original benign-collapse it was added for — worth running once `ae`
v2 is exercised for real, not before.
