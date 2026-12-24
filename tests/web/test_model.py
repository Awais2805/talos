import json
from datetime import datetime, timezone

import pytest

from talos.web.model import (MAX_COUNT, MAX_TEXT, Flow, Host, Sensor, Verdict, alert_from_eve,
                             flow_from_zeek)

CONN = {
    "ts": 1000.5, "uid": "C1", "id.orig_h": "10.0.0.5", "id.orig_p": 51000,
    "id.resp_h": "93.184.216.34", "id.resp_p": 443, "proto": "tcp", "service": "ssl",
    "duration": 1.5, "orig_bytes": 100, "resp_bytes": 2000, "orig_pkts": 5,
    "resp_pkts": 6, "conn_state": "SF",
}
EVE = {
    "timestamp": "2026-12-22T19:00:00.123456+0000", "event_type": "alert", "flow_id": 7,
    "src_ip": "10.0.0.5", "src_port": 51000, "dest_ip": "93.184.216.34", "dest_port": 443,
    "proto": "TCP",
    "alert": {"signature": "ET TEST", "category": "Misc", "severity": 2, "signature_id": 1},
}
EPOCH = datetime(2026, 12, 22, 19, 0, 0, 123456, tzinfo=timezone.utc).timestamp()


def test_flow_fields_and_json_shape():
    flow = flow_from_zeek(CONN, "s1")
    assert flow.to_dict() == {
        "id": "s1:C1", "ts": 1000.5, "sensor": "s1", "src": "10.0.0.5", "sport": 51000,
        "dst": "93.184.216.34", "dport": 443, "proto": "tcp", "service": "ssl",
        "duration": 1.5, "orig_bytes": 100, "resp_bytes": 2000, "orig_pkts": 5,
        "resp_pkts": 6, "state": "SF",
        "verdict": {"status": "unscored", "klass": None, "source": None, "detail": None,
                    "confidence": None, "severity": None},
    }


def test_missing_numbers_stay_none_not_zero():
    record = {k: CONN[k] for k in ("ts", "uid", "id.orig_h", "id.resp_h", "proto")}
    flow = flow_from_zeek(record, "s")
    for name in ("sport", "dport", "service", "duration", "orig_bytes", "resp_bytes",
                 "orig_pkts", "resp_pkts", "state"):
        assert getattr(flow, name) is None, name
    assert flow_from_zeek({**CONN, "orig_bytes": 0}, "s").orig_bytes == 0


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1, "-", "x", True, None, []])
def test_bad_optional_numbers_become_none(bad):
    flow = flow_from_zeek({**CONN, "duration": bad, "orig_bytes": bad, "id.orig_p": bad}, "s")
    assert (flow.duration, flow.orig_bytes, flow.sport) == (None, None, None)
    json.dumps(flow.to_dict(), allow_nan=False)


def test_to_dict_never_emits_non_finite():
    values = [Verdict("labelled", confidence=float("nan")),
              Host("10.0.0.1", True, None, first_seen=float("inf")),
              Sensor("s", "s", "zeek", capture_loss=float("-inf")),
              Flow("a", 1.0, "s", "10.0.0.1", 1, "10.0.0.2", 2, "tcp", None,
                   float("nan"), None, None, None, None, None,
                   Verdict("labelled", confidence=float("inf")))]
    for value in values:
        json.dumps(value.to_dict(), allow_nan=False)


@pytest.mark.parametrize("ts", [
    EPOCH, str(EPOCH), "2026-12-22T19:00:00.123456Z", "2026-12-22T19:00:00.123456+0000",
    "2026-12-22T21:00:00.123456+02:00", "2026-12-22T14:00:00.123456-0500",
    "2026-12-22T19:00:00.123456",
])
def test_timestamps(ts):
    assert flow_from_zeek({**CONN, "ts": ts}, "s").ts == pytest.approx(EPOCH, abs=1e-6)


def test_nanosecond_fraction():
    ts = "2026-12-22T19:00:00.123456789Z"
    assert flow_from_zeek({**CONN, "ts": ts}, "s").ts == pytest.approx(EPOCH, abs=1e-6)


@pytest.mark.parametrize("patch", [
    {"uid": None}, {"ts": None}, {"ts": "soon"}, {"ts": float("nan")}, {"id.orig_h": None},
    {"id.resp_h": "<img src=x>"}, {"id.resp_h": 5}, {"proto": None}, {"proto": 6},
])
def test_unusable_conn_record(patch):
    with pytest.raises(ValueError):
        flow_from_zeek({**CONN, **patch}, "s")


def test_non_dict_record():
    with pytest.raises(ValueError):
        flow_from_zeek([1], "s")
    assert alert_from_eve([1], "s") is None


def test_alert():
    alert = alert_from_eve(EVE, "s1")
    assert alert.ts == pytest.approx(EPOCH, abs=1e-6)
    assert (alert.proto, alert.source, alert.signature, alert.category, alert.severity) == (
        "tcp", "suricata", "ET TEST", "Misc", 2)
    assert alert.flow_id is None  # Suricata's flow_id is not a Talos flow id
    assert alert.id == alert_from_eve(dict(EVE), "s1").id
    assert alert.id != alert_from_eve({**EVE, "src_port": 51001}, "s1").id
    json.dumps(alert.to_dict(), allow_nan=False)


def test_alert_offset_respected():
    alert = alert_from_eve({**EVE, "timestamp": "2026-12-22T20:00:00.123456+0100"}, "s")
    assert alert.ts == pytest.approx(EPOCH, abs=1e-6)


def test_non_alert_and_unusable_alert():
    assert alert_from_eve({**EVE, "event_type": "flow"}, "s") is None
    for patch in ({"alert": None}, {"timestamp": None}, {"src_ip": ""}, {"proto": None}):
        with pytest.raises(ValueError):
            alert_from_eve({**EVE, **patch}, "s")


def test_ipv6_and_icmp_normalised():
    flow = flow_from_zeek({**CONN, "id.orig_h": "fe80::1", "proto": "icmp"}, "s")
    alert = alert_from_eve({**EVE, "src_ip": "FE80:0000:0000:0000:0000:0000:0000:0001",
                            "proto": "IPv6-ICMP", "src_port": None}, "s")
    assert flow.src == alert.src == "fe80::1"
    assert flow.proto == alert.proto == "icmp"
    assert alert.sport is None


def test_oversized_values_from_logs_are_capped():
    long = "A" * 100_000
    flow = flow_from_zeek({**CONN, "service": long, "conn_state": long, "orig_bytes": 10**400,
                           "resp_bytes": MAX_COUNT + 1, "orig_pkts": 1e300}, "s")
    assert len(flow.service) == len(flow.state) == MAX_TEXT
    assert (flow.orig_bytes, flow.resp_bytes, flow.orig_pkts) == (None, None, None)
    assert flow_from_zeek({**CONN, "orig_bytes": MAX_COUNT}, "s").orig_bytes == MAX_COUNT
    alert = alert_from_eve({**EVE, "alert": {"signature": long, "category": long}}, "s")
    assert len(alert.signature) == len(alert.category) == MAX_TEXT
    assert len(flow_from_zeek({**CONN, "proto": long}, "s").proto) == MAX_TEXT


@pytest.mark.parametrize("patch", [
    {"uid": "C" * 129}, {"id.orig_h": "fe80::1%" + "z" * 100}, {"id.orig_h": "SECRET"},
    {"ts": "SECRET"}, {"ts": "2026-99-99T00:00:00"},
])
def test_rejections_do_not_quote_the_input(patch):
    with pytest.raises(ValueError) as caught:
        flow_from_zeek({**CONN, **patch}, "s")
    assert "SECRET" not in str(caught.value) and "99" not in str(caught.value)
