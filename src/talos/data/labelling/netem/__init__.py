"""Labelling method `netem`: the emulator's schedules joined onto Zeek conn.

A flow is an attack when the attacker is one endpoint, that window's victim is
the other, and it starts inside the window (give or take `TOLERANCE`). The
join, the columns and the writer are the schedule method's. What differs:

  outside every window   the attacker's flows are `uncertain`. The emulator's
                         own labeller gives them the nearest window's family;
                         that is a guess, and it is not repeated here.
  everything else        benign by construction: the emulator launches attacks
                         from one address only.

One dataset holds many runs, one capture per run, and each capture needs its
own schedule: a capture without one would have its attacks read as benign.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import ClassVar

from talos.common.provenance import ProvenanceService, Sha12
from talos.common.validation import Check, ValidationGate
from talos.data.extraction.base import CONN_BACKBONE, FLOW_ID
from talos.data.labelling.base import LABELLERS, LabellingError, LabellingMethod
from talos.data.labelling.netem.schedule import (
    CAPTURE, TOLERANCE, Schedule, parse_schedule,
)
from talos.data.labelling.schedule.closed_world import ClosedWorldResolver
from talos.data.labelling.schedule.execution import ExecutionClassifier
from talos.data.labelling.schedule.join import IntervalJoinBuilder
from talos.data.labelling.schedule.manifest import AttackRule
from talos.data.labelling.schedule.validate import (
    counts_reconcile, silent_rules, uid_is_unique,
)
from talos.data.labelling.schedule.writer import EXTRAS, LabelWriter
from talos.data.labelling.taxonomy import TaxonomyMapper

SOURCE = "netem"
OUTSIDE = "attacker-outside-schedule"


def read_schedules(lake, dataset: str) -> dict[str, tuple[Schedule, str]]:
    """run -> (schedule, its text), for every schedule in the raw zone."""
    out = {}
    for uri in lake.list(lake.uri("raw", dataset=dataset, source=SOURCE)):
        name = uri.rsplit("/", 1)[-1]
        if name.startswith("schedule_") and name.endswith(".json"):
            run = name[len("schedule_"):-len(".json")]
            text = lake.read_text(uri)
            out[run] = (parse_schedule(text, run), text)
    return out


@dataclass
class NetemReport:
    dataset: str
    source: str
    method: str
    method_sha: str
    runs: int
    total_flows: int
    attack_flows: int
    #: (class, family, flows, attempted), over all runs.
    per_family: tuple
    #: Attacker flows outside every window, marked uncertain.
    outside: int
    output: str | None = None

    def table(self) -> str:
        lines = [f"{'class':<13}{'family':<14}{'flows':>10}{'attempted':>11}"]
        lines += [f"{c:<13}{f:<14}{n:>10,}{a:>11,}" for c, f, n, a in self.per_family]
        lines += [f"{'ATTACK':<27}{self.attack_flows:>10,}",
                  f"{'benign':<27}{self.total_flows - self.attack_flows - self.outside:>10,}",
                  f"{'uncertain (attacker)':<27}{self.outside:>10,}",
                  f"{'TOTAL':<27}{self.total_flows:>10,}"]
        return "\n".join(lines)

    def summary(self) -> str:
        return (f"{self.runs} run(s). Portscan is outside core-5 and marked "
                f"out-of-space. Uncertain rows are attacker flows that matched no "
                f"window (tolerance {TOLERANCE:g} s).")

    def to_dict(self) -> dict:
        return {"dataset": self.dataset, "label_method": self.method,
                "method_sha": self.method_sha, "runs": self.runs,
                "total_flows": self.total_flows, "attack_flows": self.attack_flows,
                "outside_schedule": self.outside, "output": self.output,
                "per_family": [list(r) for r in self.per_family]}


@LABELLERS.register
class NetemLabeller(LabellingMethod):
    """Attack schedules the emulator wrote itself, one per capture."""

    name: ClassVar[str] = "netem"
    extras: ClassVar[tuple[str, ...]] = EXTRAS
    requires: ClassVar[tuple[str, ...]] = (CONN_BACKBONE, FLOW_ID)

    def __init__(self, cfg, lake=None, spec=None, allow_untrained: bool = False,
                 skip_audit_gate: bool = False):
        if spec is None:
            from talos.data.labelling.method import MethodLoader
            spec = MethodLoader().load(self.name)
        super().__init__(cfg, lake, spec=spec, allow_untrained=allow_untrained,
                         skip_audit_gate=skip_audit_gate)

    def method_sha(self, dataset: str) -> Sha12:
        """Moves when a run is added, so relabelling then needs `--force`."""
        texts = sorted(read_schedules(self.lake, dataset).items())
        parts = [str(self.spec.method_sha()), str(TOLERANCE),
                 *(f"{run}:{text}" for run, (_, text) in texts)]
        return Sha12(hashlib.sha256("\n".join(parts).encode()).hexdigest()[:12])

    def _rules(self, schedules: list[Schedule]) -> list[AttackRule]:
        taxonomy = TaxonomyMapper(self.spec.taxonomy)
        rules = []
        for schedule in schedules:
            for a in schedule.attacks:
                rules.append(AttackRule(
                    rid=len(rules), name=a.family, t0=a.start - TOLERANCE,
                    t1=a.end + TOLERANCE, t1_raw=a.end,
                    attackers=(schedule.attacker,), victims=(a.victim,),
                    subnet_prefix=None, date=schedule.run, start=f"{a.start:.0f}",
                    end=f"{a.end:.0f}", canonical=taxonomy.canonical(a.family),
                    needs_payload=taxonomy.requires_payload(a.family)))
        return rules

    def label(self, dataset: str, feature_space: str, source: str | None = None,
              write: bool = True, force: bool = False) -> NetemReport:
        """`source` is a conn parquet glob to label instead, as for `schedule`."""
        lake = self.lake
        if source:
            glob = source
            base = (source.split("**")[0] if "**" in source
                    else source.rsplit("/", 1)[0] + "/")
        else:
            zone = lake.uri("parquet", dataset=dataset, source=SOURCE,
                            feature_space=feature_space)
            if not lake.list(zone):
                raise LabellingError(
                    f"nothing to label: no parquet under {zone}. Run `talos netem "
                    f"import`, `talos extract` and `talos convert` first.")
            glob, base = f"{zone}/**/conn.parquet", f"{zone}/"

        found = read_schedules(lake, dataset)
        duck = lake.duck
        join = IntervalJoinBuilder()
        conn = join.conn_cte(glob, base)
        runs = []
        for capture, in duck.sql(f"WITH {conn} SELECT DISTINCT capture FROM conn ORDER BY 1"):
            match = CAPTURE.fullmatch(capture)
            if not match or match[1] not in found:
                raise LabellingError(
                    f"capture {capture!r} has no schedule in the raw zone; its "
                    f"attacks would be labelled benign")
            runs.append(match[1])
        unused = sorted(set(found) - set(runs))
        if unused:
            raise LabellingError(
                f"no parquet for run(s) {', '.join(unused)}; extract and convert "
                f"them first, so the table holds every imported run")

        schedules = [found[run][0] for run in runs]
        rules = self._rules(schedules)
        attackers = ", ".join(f"'{a}'" for a in sorted({s.attacker for s in schedules}))
        # The shared writer reads "uncertain" off a `quarantined` table. Here
        # that is: the attacker is an endpoint and no window claimed the flow.
        ctes = (join.base_ctes(rules, glob, base) + f""",
      quarantined AS (
        SELECT c.uid, '{OUTSIDE}' AS qreason
        FROM conn c LEFT JOIN matched m USING (uid)
        WHERE m.uid IS NULL AND (c."id.orig_h" IN ({attackers})
                                 OR c."id.resp_h" IN ({attackers}))
      )""")

        execution = ExecutionClassifier()
        measurable = "orig_bytes" in duck.columns(glob)
        total, distinct = duck.one(
            f"WITH {conn} SELECT count(*), count(DISTINCT uid) FROM conn")
        hit = duck.sql(
            f"{ctes} SELECT m.rclass, m.rname, m.rid, count(*), "
            f"{execution.attempted_count_sql(measurable=measurable)} "
            f"FROM matched m JOIN conn c USING (uid) GROUP BY 1, 2, 3")
        outside = duck.one(f"{ctes} SELECT count(*) FROM quarantined")[0]
        per_family: dict[tuple, list] = {}
        for family, raw, _rid, n, attempted in hit:
            row = per_family.setdefault((family, raw), [0, 0])
            row[0] += n
            row[1] += attempted or 0
        attack = sum(r[3] for r in hit)

        # The schedule method's fatal checks. Its benign burst audit is left
        # out: its thresholds are tuned to the CIC captures.
        fired = {r[2] for r in hit}
        gate = ValidationGate("labelling")
        gate.register(Check("silent rules", silent_rules,
                            requires=("silent_rules", "rules_total")))
        gate.register(Check("uid unique in conn", uid_is_unique,
                            requires=("total_flows", "distinct_uids")))
        gate.register(Check("counts reconcile", counts_reconcile,
                            requires=("attack_flows", "total_flows")))
        result = gate.run_all({
            "silent_rules": [r for r in rules if r.rid not in fired],
            "rules_total": len(rules), "total_flows": total,
            "distinct_uids": distinct, "attack_flows": attack})
        report = NetemReport(
            dataset=dataset, source=glob, method=self.run_name,
            method_sha=self.method_sha(dataset), runs=len(runs), total_flows=total,
            attack_flows=attack, outside=outside,
            per_family=tuple((*k, *v) for k, v in sorted(per_family.items())))
        provenance = ProvenanceService(self.cfg.reports)
        provenance.run_report(f"labelling_netem_{dataset}",
                              {**report.to_dict(), "gate": result.to_dict()})
        ValidationGate.raise_on_fail(result)

        if write:
            writer = LabelWriter(execution, ClosedWorldResolver(), provenance,
                                 space=self.spec.label_space)
            rel = duck.relation(writer.build_query(ctes, True, measurable=measurable))
            rel = writer.stamp(rel, dataset, report.method, report.method_sha,
                               datetime.now(timezone.utc).isoformat(timespec="seconds"))
            report.output = writer.write(
                lake, rel, dataset, feature_space, method=report.method,
                method_sha=report.method_sha, source=SOURCE, force=force)
        return report
