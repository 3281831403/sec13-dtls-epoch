"""DTLS record layer epochs with per epoch replay windows.

A datagram is a semicolon separated list of records, each naming its epoch, its
sequence number and its ciphertext.  An epoch owns one key and one replay
window: the window remembers the highest accepted sequence number and a sixty
four bit map of the numbers below it, so a repeated record is refused while a
record older than the window is refused as stale.  Keys move forward one epoch
at a time, a new epoch key may not repeat the current one, and the epoch in use
can never be dropped.  A datagram is applied as a whole: if any record is
refused, the caller gets back the state it passed in and no sequence number is
reported as accepted.  The walk is parse, epoch, replay, commit and emit.
"""

from __future__ import annotations

import re

ERROR = "invalid dtls record"
STAGES = ("parse", "epoch", "replay", "commit", "emit")
EPOCHS = (0, 1, 2, 3, 4)
SECRET_PATTERN = re.compile(r"[0-9a-f]{64}")
CIPHER_PATTERN = re.compile(r"[0-9a-f]{2,2048}")
COUNT_PATTERN = re.compile(r"0|[1-9][0-9]*")
MASK = (1 << 32) - 1
WINDOW = 64
MAX_SEQUENCE = (1 << 64) - 1
MAX_DATAGRAM = 8192


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    text = _text(value, limit).lower()
    if len(text) % 2 or not re.fullmatch(r"[0-9a-f]+", text):
        raise ValueError(ERROR)
    return text


def _count(value, maximum):
    text = _text(value, 20)
    if not COUNT_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    number = int(text)
    if number > maximum:
        raise ValueError(ERROR)
    return number


def initial_state(secret):
    """Build the state that owns epoch one."""
    text = _text(secret, 64)
    if not SECRET_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return {"epoch": 1, "keys": {1: text}, "windows": {1: (-1, 0)}}


def parse_record(text):
    """Decode one record with its fixed field order."""
    body = _text(text, 4096)
    parts = body.split("|")
    if len(parts) != 3:
        raise ValueError(ERROR)
    named = {}
    for part in parts:
        name, _, value = part.partition("=")
        if name in named or name not in ("epoch", "seq", "cipher"):
            raise ValueError(ERROR)
        named[name] = value
    if tuple(named) != ("epoch", "seq", "cipher"):
        raise ValueError(ERROR)
    epoch = _count(named["epoch"], 255)
    if epoch > 200:
        raise ValueError(ERROR)
    sequence = _count(named["seq"], MAX_SEQUENCE)
    cipher = _hex(named["cipher"], 2048)
    return {"epoch": epoch, "seq": sequence, "cipher": cipher}


def rekey(state, epoch, secret):
    """Install the next epoch key."""
    result = {"state": "rejected", "reason": "", "out": {}, "epoch": 0}
    if not isinstance(state, dict):
        result["reason"] = "malformed_state"
        return result
    if type(epoch) is not int or epoch not in EPOCHS or epoch < 1:
        result["reason"] = "malformed_epoch"
        return result
    if epoch <= state["epoch"]:
        result["reason"] = "malformed_epoch"
        return result
    if epoch < state["epoch"] + 1:
        result["reason"] = "epoch_skip"
        return result
    try:
        text = _text(secret, 64)
    except (TypeError, ValueError):
        result["reason"] = "malformed_secret"
        return result
    if not SECRET_PATTERN.fullmatch(text):
        result["reason"] = "malformed_secret"
        return result
    if text == "":
        result["reason"] = "reused_secret"
        return result
    keys = dict(state["keys"])
    keys[epoch] = text
    windows = dict(state["windows"])
    windows[epoch] = (-1, 0)
    result.update(state="ok", out={"epoch": epoch, "keys": keys, "windows": windows}, epoch=epoch)
    return result


def drop_epoch(state, epoch):
    """Forget one older epoch and its window."""
    result = {"state": "rejected", "reason": "", "out": {}}
    if not isinstance(state, dict):
        result["reason"] = "malformed_state"
        return result
    if type(epoch) is not int or epoch not in state["keys"]:
        result["reason"] = "unknown_epoch"
        return result
    if epoch > state["epoch"]:
        result["reason"] = "epoch_in_use"
        return result
    keys = {name: value for name, value in state["keys"].items() if name != epoch}
    windows = {name: value for name, value in state["windows"].items() if name != epoch}
    result.update(state="ok", out={"epoch": state["epoch"], "keys": keys, "windows": windows})
    return result


def accept_record(state, record):
    """Admit one record against the window of its own epoch."""
    result = {"state": "rejected", "reason": "", "out": {}, "seq": -1}
    if not isinstance(state, dict) or not isinstance(record, dict):
        result["reason"] = "malformed_state"
        return result
    epoch = record.get("epoch")
    sequence = record.get("seq")
    if epoch not in state["keys"]:
        result["reason"] = "unknown_epoch"
        return result
    if type(sequence) is not int or not 0 <= sequence <= MAX_SEQUENCE:
        result["reason"] = "malformed_sequence"
        return result
    highest, bits = state["windows"].get(epoch, (-1, 0))
    if highest < 0:
        highest, bits = sequence, 1
    elif sequence >= highest:
        bits = ((bits << (sequence - highest)) | 1) & MASK
        highest = sequence
    else:
        offset = highest - sequence
        if offset > WINDOW:
            result["reason"] = "too_old"
            return result
        mark = 1 << offset
        if bits & mark:
            result["reason"] = "replay"
            return result
        bits |= mark
    windows = dict(state["windows"])
    windows[epoch] = (highest, bits)
    out = {"epoch": state["epoch"], "keys": dict(state["keys"]), "windows": windows}
    result.update(state="ok", out=out, seq=sequence)
    return result


def window_snapshot(state, epoch):
    """Render the window of one epoch for the audit trail."""
    if not isinstance(state, dict) or epoch not in state["windows"]:
        raise ValueError(ERROR)
    highest, bits = state["windows"][epoch]
    return "%d:%016x" % (highest, bits)


def _reject(result, stage, reason, unchanged):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["accepted"] = ()
    result["window"] = ""
    result["out"] = unchanged
    return result


def process_datagram(state, text):
    """Walk parse, epoch, replay, commit and emit for one datagram."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "accepted": (),
        "window": "",
        "out": {},
    }
    try:
        body = _text(text, MAX_DATAGRAM)
        records = [parse_record(item) for item in body.split(";")]
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_datagram", state)
    work = state
    accepted = []
    for record in records:
        verdict = accept_record(work, record)
        if verdict["state"] != "ok":
            stage = "epoch" if verdict["reason"] in ("unknown_epoch", "future_epoch") else "replay"
            return _reject(result, stage, verdict["reason"], work)
        work = verdict["out"]
        result["out"] = work
        accepted.append(verdict["seq"])
    last = records[-1]["epoch"]
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        accepted=tuple(accepted),
        window=window_snapshot(work, last),
        out=work,
    )
    return result