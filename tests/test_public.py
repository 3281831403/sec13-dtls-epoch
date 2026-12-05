"""Public smoke tests for DTLS record epochs with replay windows."""

from __future__ import annotations

import pytest

from dtlsepoch import (
    STAGES,
    accept_record,
    drop_epoch,
    initial_state,
    parse_record,
    process_datagram,
    rekey,
    window_snapshot,
)

SECRET = "aa" * 32
SECRET2 = "bb" * 32
REC0 = "epoch=1|seq=0|cipher=ab"


def test_records_are_canonical() -> None:
    record = parse_record(REC0)
    assert record == {"epoch": 1, "seq": 0, "cipher": "ab"}
    assert parse_record("epoch=4|seq=18446744073709551615|cipher=cd")["seq"] == 18446744073709551615
    for broken in (
        "epoch=1|seq=0|cipher=AB",
        "epoch=1|seq=0|cipher=0xab",
        "epoch=9|seq=0|cipher=ab",
        "epoch=1|seq=01|cipher=ab",
        "epoch=1|seq=0|cipher=abc",
        "epoch=1|seq=0",
        "seq=0|epoch=1|cipher=ab",
        "epoch=1|seq=0|cipher=ab|tag=cd",
        "",
    ):
        with pytest.raises(ValueError):
            parse_record(broken)


def test_keys_move_one_epoch_at_a_time() -> None:
    state = initial_state(SECRET)
    assert state["epoch"] == 1
    second = rekey(state, 2, SECRET2)
    assert second["state"] == "ok"
    assert second["out"]["epoch"] == 2
    assert sorted(second["out"]["keys"]) == [1, 2]
    assert rekey(state, 3, SECRET2)["reason"] == "epoch_skip"
    assert rekey(state, 2, SECRET)["reason"] == "reused_secret"
    assert rekey(state, 1, SECRET2)["reason"] == "malformed_epoch"
    assert rekey(state, 5, SECRET2)["reason"] == "malformed_epoch"
    assert rekey(state, 2, "AB" * 32)["reason"] == "malformed_secret"
    assert rekey(second["out"], 3, SECRET)["state"] == "ok"
    with pytest.raises(ValueError):
        initial_state("aa")


def test_windows_track_the_highest_and_the_bitmap() -> None:
    state = initial_state(SECRET)
    first = accept_record(state, {"epoch": 1, "seq": 0, "cipher": "ab"})
    assert first["state"] == "ok"
    assert first["seq"] == 0
    assert window_snapshot(first["out"], 1) == "0:0000000000000001"
    jumped = accept_record(first["out"], {"epoch": 1, "seq": 35, "cipher": "cd"})
    assert jumped["state"] == "ok"
    assert window_snapshot(jumped["out"], 1) == "35:0000000800000001"
    assert accept_record(jumped["out"], {"epoch": 1, "seq": 0, "cipher": "ab"})["reason"] == "replay"
    assert accept_record(jumped["out"], {"epoch": 1, "seq": 35, "cipher": "cd"})["reason"] == "replay"
    far = accept_record(jumped["out"], {"epoch": 1, "seq": 200, "cipher": "ef"})["out"]
    assert accept_record(far, {"epoch": 1, "seq": 136, "cipher": "11"})["reason"] == "too_old"
    assert accept_record(far, {"epoch": 1, "seq": 137, "cipher": "12"})["state"] == "ok"
    assert accept_record(far, {"epoch": 9, "seq": 0, "cipher": "13"})["reason"] == "unknown_epoch"


def test_epochs_are_dropped_only_behind_the_current_one() -> None:
    state = rekey(initial_state(SECRET), 2, SECRET2)["out"]
    dropped = drop_epoch(state, 1)
    assert dropped["state"] == "ok"
    assert sorted(dropped["out"]["keys"]) == [2]
    assert sorted(dropped["out"]["windows"]) == [2]
    assert drop_epoch(state, 2)["reason"] == "epoch_in_use"
    assert drop_epoch(state, 3)["reason"] == "unknown_epoch"
    assert drop_epoch(state, 0)["reason"] == "unknown_epoch"


def test_datagrams_apply_as_a_whole() -> None:
    state = initial_state(SECRET)
    text = "epoch=1|seq=0|cipher=ab;epoch=1|seq=1|cipher=cd"
    accepted = process_datagram(state, text)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["accepted"] == (0, 1)
    assert accepted["window"] == "1:0000000000000003"
    assert process_datagram(state, text) == accepted
    duplicate = process_datagram(state, text + ";epoch=1|seq=0|cipher=ab")
    assert duplicate["state"] == "rejected"
    assert duplicate["stage"] == "replay"
    assert duplicate["reason"] == "replay"
    assert duplicate["stages"] == ["parse", "epoch", "replay"]
    assert duplicate["accepted"] == ()
    assert duplicate["out"] == state
    assert duplicate["window"] == ""
    assert process_datagram(state, "epoch=1|seq=0|cipher=AB")["stages"] == ["parse"]