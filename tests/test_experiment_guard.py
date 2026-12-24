"""The roles, enforced: what may not train is refused by name."""

from dataclasses import replace

import pytest

from talos.data.labelling.behavioural.pool import PartitionLoader
from talos.experiment import (ExperimentError, ExperimentLoader, RoleError,
                              require_consistent_pools, require_trainable)


@pytest.fixture(scope="module")
def xdg():
    return ExperimentLoader().load("xdg")


def test_train_datasets_are_allowed(xdg):
    require_trainable(xdg, ["cic-ids-2017", "cic-ids-2018"])


def test_a_holdout_is_refused_with_its_role_and_reason(xdg):
    with pytest.raises(RoleError) as caught:
        require_trainable(xdg, ["cic-ids-2017", "cic-ddos-2019"])
    message = str(caught.value)
    assert "cic-ddos-2019: role holdout" in message
    assert "domain leakage" in message
    assert "cic-ids-2017: role" not in message
    assert isinstance(caught.value, ExperimentError)


def test_audit_and_unassigned_are_refused_and_all_offenders_named(xdg):
    spec = replace(xdg, datasets={"a": {"role": "train"},
                                  "b": {"role": "audit", "reason": "hand check"}})
    with pytest.raises(RoleError) as caught:
        require_trainable(spec, ["a", "b", "never-declared"])
    message = str(caught.value)
    assert "b: role audit (hand check)" in message
    assert "never-declared: role unassigned" in message
    assert "a: role" not in message


def test_the_shipped_xdg_pools_agree_with_the_shipped_experiment(xdg):
    require_consistent_pools(xdg, PartitionLoader().load("xdg"))


def test_a_pool_drawing_from_the_holdout_is_refused(xdg):
    partition = PartitionLoader().load("xdg")
    leaky = replace(partition, datasets=(*partition.datasets, "cic-ddos-2019"))
    with pytest.raises(RoleError, match=r"partition 'xdg'[\s\S]*cic-ddos-2019: role holdout"):
        require_consistent_pools(xdg, leaky)
