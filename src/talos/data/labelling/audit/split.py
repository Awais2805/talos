"""Which half of the audited slice a flow belongs to.

The audit file is the only ground truth, so a learned labeller that fine-tuned
on a row must never be scored on it. Whole time blocks move together: flows of
one flood in one block are near copies, and dividing them would let a method be
scored on what it had effectively already seen.
"""

from __future__ import annotations

from talos.data.labelling.audit.candidates import AuditError
from talos.model.frame import BLOCK_SECONDS

FINETUNE = "finetune"
SCORE = "score"

#: Changing this moves rows between halves, so any model already fine-tuned
#: would be scored on rows it has seen.
SEED = "audit-split-1"


def split_sql(alias: str = "") -> str:
    """SQL giving `FINETUNE` or `SCORE` from a row's `capture` and `ts`.

    NULL when either is missing or `ts` is not a number: such a row has no
    block, so it belongs to neither half. md5 rather than DuckDB's `hash`,
    which may change between versions and would silently re-deal the halves.
    """
    prefix = f"{alias}." if alias else ""
    block = (f"CAST(floor(TRY_CAST({prefix}ts AS DOUBLE) / {BLOCK_SECONDS}) "
             f"AS BIGINT)")
    key = (f"'{SEED}|' || CAST({prefix}capture AS VARCHAR) || '|' || "
           f"CAST({block} AS VARCHAR)")
    return (f"CASE WHEN {prefix}capture IS NULL OR {block} IS NULL THEN NULL "
            f"WHEN substr(md5({key}), 1, 1) < '8' THEN '{FINETUNE}' "
            f"ELSE '{SCORE}' END")


def require_split_keys(duck, rel, what: str = "the audit file") -> None:
    """Refuse rows that cannot be placed, rather than drop them unnoticed."""
    missing = [c for c in ("capture", "ts") if c not in rel.columns]
    if missing:
        raise AuditError(
            f"{what} has no {', '.join(missing)} column, so its rows cannot be "
            f"divided into fine-tuning and scoring halves. Move it aside, run "
            f"`talos audit emit` again (it overwrites) and copy the verdicts "
            f"across by uid.")
    unplaced = duck.one(f"SELECT count(*) FROM ({rel.sql_query()}) a "
                        f"WHERE ({split_sql('a')}) IS NULL")[0]
    if unplaced:
        raise AuditError(
            f"{what}: {unplaced} row(s) have an empty capture or ts, or a ts "
            f"that is not epoch seconds, so they cannot be placed in the "
            f"fine-tuning or scoring half. Restore both columns from the "
            f"emitted file.")
