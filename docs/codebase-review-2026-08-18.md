# Codebase review — file/function size and modularity

Read-only audit of `src/talos/` (27 files over 250 lines, all read in full) plus a size-only pass over `tests/`. No code changed.

## Summary

- `src/talos/` totals ~15,600 lines across ~100 files. Most of it is proportionate to what it does — small, single-purpose modules with short methods. This is a well-factored codebase, not a sprawling one.
- Five files are worth actual attention. Ranked by how much cutting they'd repay:
  1. **`cli.py` (1078 lines)** — the only file large enough that "modularise it" is a project on its own. Not complex, just twelve unrelated commands stacked in one file.
  2. **`data/profiling/eda/compare.py`, function `compare_one` (~300 lines)** — one function doing five unrelated jobs (class distribution, numeric drift, categorical drift, correlation, per-peer). The clearest single-function split candidate in the repo.
  3. **`data/profiling/eda/render.py` (951 lines)** — half chart-drawing primitives, half page-assembly. A clean two-file split, low risk.
  4. **A real bug**, not a size issue: `TabCLLabeller.pretrain` (`behavioural/tabcl.py:288`) doesn't accept the `keyed=`/`duck=` kwargs that `BehaviouralMethod.fit` (`behavioural/base.py:289`) passes it, and references `keyed`/`duck` as free variables inside its loop. This will raise `TypeError`/`NameError` the first time TabCL's pseudo-label refresh path actually runs. Worth fixing regardless of the size review.
  5. ~~Duplicated stale-output check~~ — **FIXED 2026-08-18**, see below (was actually three copies, not two).
- Everything else flagged below is minor (a few functions worth a helper extraction) or explicitly **not** worth touching — see the last section.

---

## Worth cutting down

### `src/talos/cli.py` — 1078 lines

**What it is:** argparse wiring for 12 subcommands (`init`, `config`, `ingest`, `extract`, `convert`, `label`, `audit`, `oracle`, `screen`, `relevance`, `validity`, `pools`), each as a `cmd_*` function: build an `ArgumentParser`, load `Config`, call into the real logic (which mostly lives elsewhere already — `IngestionService`, `LabellingEngine`, `FeatureScreener`, etc.), print a report.

**Why it's long:** breadth, not depth. No single function is doing too much internally (`cmd_screen` and `cmd_relevance` are the longest at ~100 lines each, and that's mostly argparse flag declarations). The problem is that changing anything about, say, `talos oracle` requires scrolling past eleven other unrelated commands to find it, and the file will keep growing by ~80 lines every time a command is added.

**Suggestion:** turn `cli.py` into a package:
```
talos/cli/__init__.py    build_parser(), main(), STAGES, _whose, _feature_space
talos/cli/ingest.py      cmd_ingest
talos/cli/extract.py     cmd_extract, _extract_dataset
talos/cli/convert.py     cmd_convert
talos/cli/label.py       cmd_label
talos/cli/audit.py       cmd_audit, _oracle_join, _context_for, _print_origins
talos/cli/oracle.py      cmd_oracle
talos/cli/screen.py      cmd_screen
talos/cli/relevance.py   cmd_relevance
talos/cli/verify.py      cmd_verify
talos/cli/pools.py       cmd_pools
```
Each command already only imports its own dependencies lazily inside the function, so this split is mechanical — cut, paste, `from talos.cli.label import cmd_label` in `__init__.py`. No behaviour changes needed.

### `data/profiling/eda/compare.py:347` — `compare_one` (~300 lines, 347–650)

**What it is:** the whole one-vs-rest comparison for a dataset: class distribution, per-feature numeric drift (JS divergence, Cohen's d, verdict), categorical drift, Pearson + Spearman correlation structure, and per-peer breakdown — all inlined in one function, returning one big dict literal.

**Why it's long:** this is the one place in the file where "one job, done thoroughly" tips into "five jobs in a trenchcoat." Each section is independently comprehensible (and the module overall is excellent — the additive-statistics design is genuinely elegant) but `compare_one` is where all five sections' local variables pile into one scope.

**Suggestion:** extract five helpers taking `(me, others, views_self, views_rest, feats, th)` and returning their slice of the dict:
- `_class_distribution(me, others) -> (class_rows, class_js)`
- `_numeric_drift(feats, views_self, views_rest, th) -> numeric_rows`
- `_categorical_drift(me, others, views_self, views_rest) -> cat_rows`
- `_correlation_structure(views_self, views_rest, feats) -> (drift, label_corr, rank)`
- `_per_peer(others, views_self, feats) -> per_peer`

`compare_one` becomes ~40 lines: compute the two view dicts, call the five helpers, assemble the return dict. Same output, same tests should pass unchanged since nothing about the computation changes, only where it's written.

### `data/profiling/eda/render.py` — 951 lines

**What it is:** two genuinely different things sharing a file — (a) ~250 lines of SVG chart primitives (`dual_hist`, `heatmap`, `density`, `quantile_strip`, `matrix_heat`, `hbar`, `diverging_bars`, `scatter`, plus `e`/`fnum`/`pct`/`page`/`kpis`/`table`), and (b) three page-assembly functions (`render_profile` ~270 lines, `render_compare` ~220 lines, `render_index` ~50 lines) that are long because an HTML report has many sections, not because any one section is complicated.

**Suggestion:** split into `eda/charts.py` (the SVG primitives + `e`/`fnum`/`pct`/`table`/`kpis`/`page` helpers) and keep `render.py` for the three `render_*` functions, which then import from `charts`. This is a pure move — no logic changes — and immediately makes both halves easier to scan. Lower priority than `cli.py` and `compare_one` since nothing here is actually hard to follow, just long to scroll through.

Within `render_profile`/`render_compare` themselves: each is one big function building one HTML page's `body` string section by section (class balance, captures, numeric table, shape charts, correlation, joint densities, categorical, data quality...). These *could* be split into one helper per `<h2>` section, but each section is only 10–20 lines and reads fine top to bottom — I'd only do this if `charts.py`/`render.py` split isn't enough on its own. Not urgent.

---

## A correctness bug found in passing

**`data/labelling/behavioural/tabcl.py:288`**, `TabCLLabeller.pretrain(self, batches, report, supervised=None) -> tuple:`

`BehaviouralMethod.fit` (`behavioural/base.py:289`) calls it as:
```python
report.pretrain = self.pretrain(
    lambda: self._batches(duck, sources, LARGE), report, supervised=(X, y),
    keyed=lambda: self._keyed_batches(duck, sources, LARGE), duck=duck)
```
passing `keyed=` and `duck=` keyword arguments that `TabCLLabeller.pretrain`'s signature doesn't declare — this alone is a `TypeError` on every real training run. Independently, inside `pretrain`'s epoch loop (tabcl.py:350-351) the code reads `keyed` and `duck` as free variables:
```python
if keyed is not None and duck is not None:
    changed = self._reclassify(duck, keyed)
```
which aren't parameters, locals, or module globals — a `NameError` if the `TypeError` above didn't already stop it first. This looks like a signature that used to accept `keyed`/`duck` and lost them in a refactor (`base.py` still calls the old contract). Since this sits on the pseudo-label refresh path (Algorithm 2 lines 4–5), it would only fire once `refresh_every < epochs` and a refresh round is actually reached — worth a manual TabCL run to confirm before fixing, since it may already be caught somewhere I didn't trace (no exception handler visible around the `fit()` call site in `base.py:249`, so I don't think it is).

---

## Cross-file duplication

**Stale-output check — FIXED 2026-08-18 (later session).** Was triplicated, not just duplicated: `behavioural/base.py`'s `_refuse_stale`, `fusion/fuse.py`'s inlined check, and a third copy in `schedule/writer.py` (`existing_method_sha` + the check in `write()`) — this review only caught the first two. Extracted to `refuse_stale_output(lake, uri, method_sha, force, run_name, changed)` in `labelling/base.py`, called from all three; `changed` lets each caller keep naming its own actual inputs in the error text. The fusion path had no test at all before this — `tests/test_fusion.py::test_a_stale_output_is_refused_unless_forced` closes that. 637 tests passing, 6 skipped (torch), all prior unchanged.

**`fuse.py:127` `fusion_sql` vs `fusion/explain.py:39` `decision_sql`** — structurally identical CASE expressions (Eq. 17's five lines), one returning label values, one returning decision-name strings. This is *already* flagged as deliberate in `explain.py`'s docstring ("Deliberately identical in structure to `FusedLabeller.fusion_sql`") — correct call, not a cleanup target, just noting I checked it and it's intentional rather than drift.

**Report dataclasses** (`ScreenReport`, `ValidityReport`, `RelevanceReport`, `LabellingReport`, `BehaviouralReport`, `FusionReport`, `ExplainReport`, `NoiseReport` — eight of them across the reviewed files) all hand-roll `to_dict()` / `table()` / `summary()`. The *shape* repeats but the content is different in each, so there's no literal duplicated code to extract — flagging only so you're aware it's a pattern, not suggesting a base class; forcing these into a shared abstraction would likely cost more clarity than it saves.

---

## Tests: sizes only (not reviewed line-by-line)

Three tests are notably larger than the rest: `test_behavioural.py` (506), `test_screen.py` (455), `test_audit.py` (441). All three track real complexity in the modules they cover (`behavioural/base.py`+`tabcl.py` combined are ~1000 lines; `screen.py` is the largest single preprocess module; `audit/` is five source files behind one test file) — their size looks proportionate, not accidental sprawl. If any of them becomes painful to navigate, split by scenario (e.g. `test_behavioural.py` → `test_behavioural_pretrain.py` / `test_behavioural_predict.py` / `test_behavioural_write.py`), but I wouldn't do this pre-emptively.

`test_plugins.py` (401) is the only other test over 400 lines and covers `common/plugins.py` (420 lines, two full plugin-point implementations) — also proportionate.

---

## Not concerning — leave these alone

- **`data/labelling/behavioural/base.py` (558) and `tabcl.py` (485).** Long because the domain is long: `base.py` is the shared sequencing every behavioural method needs (provenance, pool draw, audit-gate check, batched prediction, writing), and `tabcl.py` implements a specific published algorithm (contrastive pretraining with periodic pseudo-label refresh) faithfully, with the paper's equation numbers as comments. The individual methods are each doing one clearly-named job. Don't split these just to hit a line count — the class boundary (one class per file) is already the right cut.
- **`common/plugins.py` (420).** Two independent, clearly-separated plugin-point implementations (`CodePlugins` for `.py` plugins, `ConfigPlugins` for `.yaml` declarations) sharing one small ABC. Every method is under 20 lines. This is what a well-factored 400-line file looks like.
- **`common/lake/lake.py` (359).** `LocalBackend`/`RemoteBackend` implementing the same ~12-method interface twice is *correct* duplication (the adapter pattern this module exists to provide), not copy-paste bloat — collapsing them would require a from-scratch storage abstraction for no benefit.
- **`data/labelling/schedule/engine.py` (375), `data/feature/vectorise.py` (346), `data/labelling/fusion/confident.py` (303), `data/preprocess/relevance.py` (315), `data/feature/featureset.py` (306), `data/labelling/behavioural/pool.py` (315), `data/preprocess/screen.py` (559).** All one cohesive class or a small family of dataclasses + a loader, with short, well-named methods (mostly under 30 lines) and comment-delimited sections. `_validate()` methods in `pool.py` and `featureset.py` run ~50-70 lines but are flat lists of independent checks — the linear shape *is* the readable shape here; breaking each check into its own one-line-body function would add navigation cost for no comprehension gain.
- **`parts/mlp.py` (228).** Four near-identical ~40-line classes (`MLPEncoder`/`MLPDecoder`/`MLPHead`/`MLPClassifier`). The repetition is structural, not accidental: each independently satisfies a different ABC in the parts registry, and factoring out the shared `TorchPart` mixin (which the file already does) is as far as that consolidation should go.
- **`data/labelling/audit/render.py` (259).** Roughly half Python, half an embedded JS/HTML template string. The embedding is a deliberate constraint (audit pages must open from `file://` with no build step, no network, no external assets), not a modularity failure — moving the JS to a sibling file would need a packaging change (`importlib.resources`) for a page that currently just works.
- **`build/lib/`** (73 files, byte-identical mirror of `src/talos/`) is a stale `setup.py build` artifact. It's already gitignored so it isn't inflating the repo, but it's real disk clutter that occasionally confuses a global grep/find. `rm -rf build/` is safe whenever you want to clear it — it regenerates on the next build.
