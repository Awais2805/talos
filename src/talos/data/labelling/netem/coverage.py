"""How far a netem dataset is from deciding anything, per attack family.

The pass mark is inconclusive under `MIN_PASS_MARK_BLOCKS` distinct 10-minute
blocks of a family, however many flows they hold: flows of one bout are near
copies. So capture time is what has to be bought, and this says how much.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from talos.data.labelling.base import LabellingError
from talos.data.labelling.space import OUT_OF_SPACE, LabelSpaceLoader
from talos.data.labelling.taxonomy import BENIGN
from talos.model.evaluation.metrics import MIN_PASS_MARK_BLOCKS
from talos.model.frame import BLOCK_SECONDS


@dataclass(frozen=True)
class Family:
    flows: int
    blocks: int
    runs: int
    in_space: bool

    @property
    def blocks_short(self) -> int:
        return max(0, MIN_PASS_MARK_BLOCKS - self.blocks) if self.in_space else 0

    @property
    def more_runs(self) -> int | None:
        """Further runs at the same blocks per run; None if no run has had one."""
        if not self.blocks_short:
            return 0
        if not self.blocks:
            return None
        return math.ceil(self.blocks_short * self.runs / self.blocks)


def coverage(duck, uri: str) -> tuple[int, dict[str, Family]]:
    """(runs in the table, family -> what it has), over the rows training and
    scoring would see: not uncertain, and not a mere attempt."""
    if "label_executed" not in duck.columns(uri):
        raise LabellingError(f"{uri} is not a netem labelled table")
    table = f"read_parquet('{uri}')"
    runs = duck.one(f"SELECT count(DISTINCT capture) FROM {table}")[0]
    core = [c for c in LabelSpaceLoader().load().classes if c != BENIGN]
    seen = {r[0]: r[1:] for r in duck.sql(
        f"SELECT label_class, count(*), count(DISTINCT (capture, "
        f"floor(ts / {BLOCK_SECONDS}))), count(DISTINCT capture) FROM {table} "
        f"WHERE label_binary AND label_quality IN ('certain', '{OUT_OF_SPACE}') "
        f"AND label_executed IS NOT FALSE GROUP BY 1")}
    return runs, {name: Family(*seen.get(name, (0, 0, 0)), in_space=name in core)
                  for name in [*core, *sorted(set(seen) - set(core))]}


def render(runs: int, families: dict[str, Family]) -> str:
    lines = [f"{runs} run(s); a family needs {MIN_PASS_MARK_BLOCKS} distinct "
             f"{BLOCK_SECONDS // 60}-minute blocks",
             f"{'family':<13}{'flows':>10}{'blocks':>8}{'runs':>6}{'short':>7}  more runs"]
    for name, f in families.items():
        more = ("outside core-5, never scored" if not f.in_space
                else "none seen; no estimate" if f.more_runs is None
                else f"about {f.more_runs}" if f.more_runs else "enough")
        lines.append(f"{name:<13}{f.flows:>10,}{f.blocks:>8}{f.runs:>6}"
                     f"{f.blocks_short:>7}  {more}")
    lines.append("The emulator has no ddos or botnet scenario: more runs do not add them.")
    return "\n".join(lines)
