# Runbook — labelling and screening across datasets

Every stage reads zone *n* and writes zone *n+1*, and never mutates its input.
Nothing below is dataset-specific: `--dataset` takes a list, and the CIC names
are examples.

## 0. Preconditions

```bash
git pull && pip install -e ".[dev,s3,torch,cl,model]"
pytest -q                     # must be 0 skipped; skips mean torch is missing
talos config                  # shows every zone, plug-in and resource it resolved
```

`pytest -q` reporting skips on the box is the first evidence the behavioural
branches can train at all. On the dev Mac they always skip — no x86_64 torch
wheel exists — so a green run there proves the SQL and the declarations, not
the models.

**Order matters, and it's not what the stage names alone suggest.** `talos
label`, `talos verify` and `talos screen` have no code dependency on each
other — `screen.py` never reads a label column (it explicitly excludes
`label_binary`/`label_class`/etc. from anything it measures) and its own
docstring says "screen the candidate features on everything judgeable without
a label." `verify`/`screen` used to default to `--zone labelled`, which meant
they would error before `talos label` ran even though nothing in their
computation touches a label — a CLI-default accident, not a real dependency.
Fixed: both now default to `--zone parquet` (`make`'s `ZONE=`, or the CLI flag
directly), so pre-label preprocessing genuinely runs pre-label. This matches
the project's own preprocessing plan (Obsidian `project - talos.md`):
0-variance/high-missingness drops and correlation/VIF clustering are
label-free and belong *before* labelling; task relevance (mutual information
against the label) and the domain-AUC cross-reference genuinely need labels
and belong *after* — that second half is `talos relevance` (§5), not `screen`.

**The command formerly named `talos validity` is now `talos verify`.**
"Validity" read as a noun with no obvious verb — audits? filters? gates? — and
it does one specific thing: counts rows that break a declared invariant
(`orig_bytes >= 0`, a connection can't end before it starts, ...) and reports
them. It flags, it never drops (row selection is experiment-scoped, decided
later). The class is `RowVerifier`, in `talos/data/preprocess/verify.py`.

**A second, real bug was caught bringing up Gate 3 for the first time against
actual data, not a fixture: `talos verify`/`talos screen` never handled a
dataset's real on-disk shape.** The `parquet` zone mirrors Zeek's per-capture
folder tree — `cic-ids-2017/Monday/conn.parquet`,
`cic-ids-2017/Friday-WorkingHours/conn.parquet`, one file per day, not one
`conn.parquet` directly under the dataset root. `talos label` already read
this correctly (`LabellingEngine._source` builds a recursive
`**/conn.parquet` glob); `verify`/`screen` built a literal, non-recursive path
and had only ever been exercised against single-file fixtures. Both now share
one `resolve_globs()` helper (`talos/data/preprocess/screen.py`) that globs
`**/conn.parquet` under `--zone parquet`, and takes an explicit `--captures
Monday Tuesday ...` list to restrict to named subfolders when you don't want
the whole dataset. `--zone labelled` is unaffected — the schedule writer
already joins every capture into one consolidated file, so a literal name is
correct there.

## 1. Row verification, before anything is fitted

Call `talos` directly rather than through `make` here — `--captures` is a
repeated-value flag and reads more clearly as a real CLI invocation than
threaded through a `make` variable, though `make verify CAPTURES="Monday
Tuesday"` works identically if you'd rather stay consistent with the rest of
this runbook.

```bash
talos verify --dataset cic-ids-2017 --zone parquet
talos verify --dataset cic-ids-2018 --zone parquet
talos verify --dataset cic-ddos-2019 --zone parquet
```

To check only specific captures instead of the whole dataset (useful for a
quick sanity pass before committing to the full run):

```bash
talos verify --dataset cic-ids-2017 --zone parquet \
  --captures Monday Tuesday Wednesday Thursday Friday-WorkingHours
```

Flags rows, drops none. Must run before the screen: a near-zero duration
dividing a real byte count gives ~1e18 B/s, a *finite* double that no NaN or Inf
check catches and that would set the scale for its whole column. Runs against
the raw `parquet` zone by default — no label needed. Pass `--zone labelled`
only if you deliberately want to check a labelled table instead.

Also enumerates the `history` alphabet. A `C` here contradicts the documented
`-C` extraction and is a finding, not a feature.

## 2. Label-free screen → the annotated schema `ae`/`tabcl`/`fused` already read

```bash
talos screen --dataset cic-ids-2017 cic-ids-2018 cic-ddos-2019 --zone parquet \
             --features conn --emit src/talos/data/feature/features/conn-screened.yaml
```

Same `--captures Monday Tuesday ...` flag as §1 is available here too, per
dataset the same way — omit it to screen every capture found (the normal
case; screening a subset only makes sense for a quick pre-flight check, never
for the real run, since the verdict must be taken over everything).

Also runs against `parquet` by default now (`ZONE=parquet`) — genuinely
pre-label, matching the docstring's stated design and the vault plan's
label-free pruning list (0-variance, high-missingness, correlation/VIF
clustering).

**`OUT` is not optional.** Without it `--emit` writes to the default
`reports/schema/conn-screened.yaml`, which nothing reads — `ae`/`tabcl`/`fused`
method.yaml already declare `features: conn-screened`, resolved from the
in-package `src/talos/data/feature/features/` directory. This command
overwrites the FIXTURE-scale placeholder currently there (its own header says
so) with real numbers. Expect `method_sha` to move and a re-run to need
`--force` afterwards; that is the staleness guard working, not a fault.

One verdict over the **union**. Screening per dataset and merging afterwards
can mark a column differently than a union-based verdict would, and every
method must see the same file.

**Nothing is deleted by this step — every declared feature stays in the file,
annotated with a `screen:` verdict (`keep`/`drop`), plus `centre`/`scale` for
survivors.** `FeatureSet.active()` is what a behavioural method's vectoriser
actually filters through at load time; the file itself keeps full information
for whoever reads it next (`talos relevance`, later the ML pipeline).

Read `reports/screen_*.json` before going on:

- `columns[].raw.extreme_ratio` (max/p99) and `skewness`, before and after
  `log1p` — the distribution evidence. **`centre`/`scale` are now written for
  you**: `--emit` measures the mean and standard deviation of each feature in the
  space it is standardised in and puts them in the generated declaration. Do not
  hand-edit them into `conn.yaml`; the base stays unstandardised on purpose.
- rows excluded before measuring. The screen excludes flows breaking a `talos
  validity` invariant so a ~1e18 B/s row does not set its column's scale;
  `--include-invalid` measures over everything instead.
- whether `local_orig` / `local_resp` survive `.active()`. If `Site::local_nets`
  was never set they are constant and the 99% dominant rule marks them `drop`.

## 3. Ground truth, where a schedule exists

```bash
make label DATASET=cic-ids-2017
make label DATASET=cic-ids-2018
make label DATASET=cic-ddos-2019
```

2017's regression target is exact: **2,119,182 flows · 18/18 rules · 533,336
attack · 25.167%**. Any drift is a defect upstream, not a labelling change.
Reads the raw `parquet` zone (unaffected by §1/§2 above — validity/screen only
flag/annotate, never drop or mutate rows) and writes the `labelled` zone.

## 3b. EDA — pre-label profile

```bash
make eda DATASET=cic-ids-2017
make eda DATASET=cic-ids-2018
make eda DATASET=cic-ddos-2019
```

A separate service from `screen`/`relevance` — it profiles for exploration and
leakage detection (identity counts, `hour_utc`, `service`, everything the model
is deliberately denied), not for feature selection, and it profiles every
feature regardless of any `screen`/`relevance` verdict. "Pre-label" here means
before *behavioural* (Path B) labelling, not before §3's ground-truth schedule
labelling — EDA's own `--zone` defaults to `labelled` and stays there
deliberately: profiling raw `parquet` collapses every flow into one
unlabelled class by construction, which defeats the point. Run it here so the
first real v3 profile (58 features, up from 27) exists right after ground
truth lands, and again in step 5b once behavioural labelling/relevance have
run too, so class balance and the post-label schema are both visible in the
same report set.

**Comparison is opt-in, not a side effect of profiling.** `make eda` above
only writes `profile_<dataset>.json` — it does not try to compare against
whatever else happens to be sitting in `reports/eda/`. With only one dataset
profiled so far there is nothing to compare against anyway, so no
`cic-ids-2018`/`cic-ddos-2019` profile needs to exist just to run this on
2017 alone. When you do want a comparison, ask for exactly the one you mean:

```bash
# pairwise: this dataset against exactly one named peer, ignoring anything
# else in the directory
make eda DATASET=cic-ids-2018 WITH=cic-ids-2017

# directory-wide: against every profile currently on disk (the old default)
make eda DATASET=cic-ids-2018 ALL=1
```

A pairwise run writes `compare_<dataset>_vs_<other>.json`, distinct from the
directory-wide `compare_<dataset>.json`, so the two are never confused on
disk. Below two profiles, `--compare-all`/`ALL=1` writes nothing at all
(and removes any stale comparison already on disk) rather than produce a
report that looks like a real "no drift found" comparison but actually
compared against nothing.

## 4. Behavioural labelling

```bash
make label-method DATASET=cic-ids-2017 METHOD=ae
make label-method DATASET=cic-ids-2017 METHOD=tabcl
make label-method DATASET=cic-ids-2017 METHOD=fused
make explain      DATASET=cic-ids-2017 METHOD=fused
```

`--explain` writes no table. The number to read is
`disagreements_won_by_second`: under the v1 branches it was ~1.00, meaning Eq. 17
always took TabCL. **Success is that share moving off 1.00, not accuracy going
up.**

### Sizing, before you start

Table VII's `epochs: 100` was set on **8,684 flows**. `xdg`'s `d_l` over
2017+2018 is **~54.8M**. At Table IX's AE throughput that is ~55 hours on a T4,
and MLOps has no GPU. Either move to a GPU instance or cut the budget
deliberately — running Table VII verbatim at this scale is a multi-day job, not
an overnight one.

## 5. Post-labelling screen → schema v1, annotated

```bash
make relevance DATASETS="cic-ids-2017 cic-ids-2018" FEATURES=conn-screened EMIT=1
```

Needs **two or more** domains: a probe with nothing to discriminate reports
`unmeasured`, not 0.5. Reads `conn-screened` (screen's marks already on it) and
emits `reports/schema/conn-screened-v1.yaml` by default — informational at this
stage, since nothing consumes it until the ML pipeline exists; no `OUT=`
override needed unless you want it somewhere specific.

**Also mark-not-drop.** Every one of `conn-screened`'s features survives into
this file too, now carrying a `relevance:` block alongside `screen:`'s
(`keep`/`drop`/`hold`/`unmeasured`) — relevance's verdict wins if the two
disagree (it runs later and knows more; see `Numeric.verdict` in
`featureset.py`). `hold` is not a failure: high domain AUC *and* high relevance
means only measured performance under leave-one-domain-out can say which it
is, and that is the ML pipeline's job, not this one's.

`joint_domain_auc` is the headline: how separable the domains are from the whole
vector. Near 1.0 means cross-domain generalisation is the hard problem the
project says it is.

## 5b. EDA — post-label profile

```bash
make eda-all DATASETS="cic-ids-2017 cic-ids-2018 cic-ddos-2019"
```

Re-profiles every dataset once labelling (and ideally relevance) has run, then
rebuilds every comparison report in one pass. This is the profile that actually
shows class imbalance per domain — `parquet`-zone profiles collapse into one
`(unlabelled)` group by construction, which is why `--zone` defaults to
`labelled`.

## An arbitrary pcap

Nothing above assumes CIC. For any capture:

```bash
talos ingest  --dataset my-capture --source honeypot /path/to/*.pcap
talos extract my-capture
talos convert --dataset my-capture
talos verify   --dataset my-capture --zone parquet
talos screen   --dataset my-capture --zone parquet --features conn
```

`--source honeypot|netem|datasets` decides which labelling is even applicable.
With no schedule, ground truth has to come from Path B — which needs a small
audited seed (`D_s`) to fine-tune on, exactly as the paper's `D_s` is "curated
via DPI/heuristics/manual checks". Use `talos audit emit` → adjudicate →
`talos audit status` to build one.

**Not yet provable end to end**: the arbitrary-pcap path is composed of stages
each proven separately, but no capture outside the three CIC datasets has been
run through it.
