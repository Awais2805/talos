"""The audit a domain passes before it is admitted (`docs/data-contract.md`).

The audit measures; it does not repair. A flagged feature or family is named in
the report so that whoever admits the domain decides with the number in front of
them. Two items cannot be measured here at all, the hand-checked label sample
and the licence and source, so a person passes them in and their absence keeps
the domain from a plain `admit`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Mapping

import numpy as np

from talos.model.frame import BENIGN, FlowFrame

#: Our choice, not a published standard. A single feature at or above this
#: separates attack from benign almost by itself, which on one testbed usually
#: means it is reading how the attack was staged.
SHORTCUT_AUC = 0.99

#: Our choice, the vault's line as `postlabel` relevance uses it
#: (`DOMAIN_AUC_HIGH`). Above it a feature mostly says where a flow came from.
DOMAIN_AUC_HIGH = 0.75

ADMIT, ADMIT_WITH_EXCLUSIONS, REJECT = "admit", "admit-with-exclusions", "reject"


@dataclass(frozen=True)
class FamilyCoverage:
    flows: int
    captures: int
    blocks: int
    #: Share of rows whose feature vector repeats an earlier row of the family.
    duplicate_share: float
    #: None when there is no reference to compare with.
    in_reference: bool | None


@dataclass(frozen=True)
class AdmissionReport:
    domain: str
    reference_domains: tuple[str, ...]
    verdict: str
    reasons: tuple[str, ...]
    families: dict[str, FamilyCoverage]
    shared_attack_families: tuple[str, ...]
    #: Per feature, direction-free AUC. None where it could not be measured.
    shortcut_auc: dict[str, float | None]
    domain_auc: dict[str, float | None]
    excluded_features: tuple[str, ...]
    excluded_families: tuple[str, ...]
    label_check: dict[str, str]
    licence: str | None
    source: str | None

    def to_dict(self) -> dict:
        return {**asdict(self),
                "thresholds": {"shortcut_auc": SHORTCUT_AUC,
                               "domain_auc_high": DOMAIN_AUC_HIGH,
                               "chosen_by": "us"}}


def _auc(values: np.ndarray, positive: np.ndarray) -> float | None:
    """Rank AUC of `values` as a score for `positive`, ties given midranks.

    Folded to at least 0.5: a feature that is perfectly LOW for one class
    separates it as well as one that is perfectly high. NaN rows are left out.
    """
    seen = ~np.isnan(values)
    values, positive = values[seen], positive[seen]
    n_pos = int(positive.sum())
    n_neg = len(positive) - n_pos
    if not n_pos or not n_neg:
        return None
    _, inverse, counts = np.unique(values, return_inverse=True, return_counts=True)
    midrank = np.cumsum(counts) - (counts - 1) / 2.0
    u = float(midrank[inverse][positive].sum()) - n_pos * (n_pos + 1) / 2.0
    auc = u / (n_pos * n_neg)
    return max(auc, 1.0 - auc)


def _duplicate_share(X: np.ndarray) -> float:
    # Compared as bytes so that two rows missing the same value are equal.
    rows = np.ascontiguousarray(X + 0.0)          # + 0.0 turns -0.0 into 0.0
    keys = rows.view(np.dtype((np.void, rows.dtype.itemsize * rows.shape[1])))
    return 1.0 - len(np.unique(keys)) / len(rows)


def audit_domain(frame: FlowFrame, domain: str,
                 reference: FlowFrame | None = None, *,
                 label_check: Mapping[str, str] | None = None,
                 licence: str | None = None,
                 source: str | None = None) -> AdmissionReport:
    """Audit the rows of `domain` in `frame` against the admitted domains.

    `label_check` maps a family to the record of its hand-checked sample.
    """
    own = frame.take(frame.domain == domain)
    if not len(own):
        raise ValueError(f"no rows of domain {domain!r} in the frame")
    if reference is not None:
        if reference.feature_names != own.feature_names:
            raise ValueError(f"reference features {reference.feature_names} differ "
                             f"from {domain!r} features {own.feature_names}")
        if not len(reference):
            raise ValueError("the reference is empty; pass None if nothing is admitted")
        if (reference.domain == domain).any():
            raise ValueError(f"the reference already holds rows of {domain!r}; "
                             f"a domain cannot be probed against itself")

    attacks = sorted(set(own.family[own.is_attack].tolist()))
    known = (set() if reference is None
             else set(reference.family[reference.is_attack].tolist()))
    shared = tuple(f for f in attacks if f in known)

    block = own.block
    families = {}
    for name in sorted(set(own.family.tolist())):
        rows = own.family == name
        in_reference = (None if reference is None
                        else bool((reference.family == name).any()))
        families[str(name)] = FamilyCoverage(
            flows=int(rows.sum()),
            captures=len(set(own.capture[rows].tolist())),
            blocks=len(set(block[rows].tolist())),
            duplicate_share=_duplicate_share(own.X[rows]),
            in_reference=in_reference)

    shortcut = {name: _auc(own.X[:, j], own.is_attack)
                for j, name in enumerate(own.feature_names)}

    # Benign only: attack mixes differ between testbeds, and that difference
    # must not be read as the network identifying itself.
    probe: dict[str, float | None] = dict.fromkeys(own.feature_names)
    if reference is not None:
        mine = own.X[~own.is_attack]
        theirs = reference.X[~reference.is_attack]
        is_mine = np.arange(len(mine) + len(theirs)) < len(mine)
        for j, name in enumerate(own.feature_names):
            probe[name] = _auc(np.concatenate([mine[:, j], theirs[:, j]]), is_mine)

    rejections = []
    if BENIGN not in families:
        rejections.append("no benign flows, so no false positive rate can be measured")
    if not attacks:
        rejections.append("no attack flows")
    elif reference is not None and not shared:
        rejections.append(f"shares no attack family with the reference: it has "
                          f"{', '.join(attacks)}; the reference has "
                          f"{', '.join(sorted(known)) or 'none'}")

    # Everything that stands between the domain and a plain admit.
    findings = []
    excluded_features = set()
    for name, auc in shortcut.items():
        if auc is not None and auc >= SHORTCUT_AUC:
            excluded_features.add(name)
            findings.append(f"shortcut: {name} alone separates attack from benign "
                            f"(AUC {auc:.4f} >= {SHORTCUT_AUC})")
    for name, auc in probe.items():
        if auc is not None and auc > DOMAIN_AUC_HIGH:
            excluded_features.add(name)
            findings.append(f"domain probe: {name} identifies the domain on benign "
                            f"flows (AUC {auc:.4f} > {DOMAIN_AUC_HIGH})")
    excluded_families = (() if reference is None
                         else tuple(f for f in attacks if f not in known))
    if excluded_families:
        findings.append(f"families not in the reference, so not comparable: "
                        f"{', '.join(excluded_families)}")
    if reference is None:
        findings.append("no reference: family overlap and the domain probe were not run")
    else:
        unmeasured = [n for n, auc in probe.items() if auc is None]
        if unmeasured:
            findings.append(f"domain probe could not be measured on benign flows "
                            f"for: {', '.join(unmeasured)}")

    checked = {f: note.strip() for f, note in (label_check or {}).items()
               if note and note.strip()}
    unchecked = [f for f in families if f not in checked]
    if unchecked:
        findings.append(f"hand-checked label sample not provided for: "
                        f"{', '.join(unchecked)}")
    licence = (licence or "").strip() or None
    source = (source or "").strip() or None
    if licence is None:
        findings.append("licence not provided")
    if source is None:
        findings.append("source not provided")

    if rejections:
        verdict, reasons = REJECT, rejections + findings
    elif findings:
        verdict, reasons = ADMIT_WITH_EXCLUSIONS, findings
    else:
        verdict = ADMIT
        reasons = [f"shares {', '.join(shared)} with the reference, has benign "
                   f"flows, no feature flagged, and every family was hand-checked"]
    repeated = [f"{f} {c.duplicate_share:.1%}" for f, c in families.items()
                if c.duplicate_share]
    if repeated:
        reasons.append(f"note, exact duplicate feature rows: {', '.join(repeated)}")

    return AdmissionReport(
        domain=domain,
        reference_domains=(() if reference is None else
                           tuple(sorted(set(map(str, reference.domain.tolist()))))),
        verdict=verdict, reasons=tuple(reasons), families=families,
        shared_attack_families=tuple(map(str, shared)),
        shortcut_auc=shortcut, domain_auc=probe,
        excluded_features=tuple(n for n in own.feature_names if n in excluded_features),
        excluded_families=tuple(map(str, excluded_families)),
        label_check=checked, licence=licence, source=source)
