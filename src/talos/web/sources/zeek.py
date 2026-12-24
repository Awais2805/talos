"""Live source: tails the log directories that `talos sensor` writes.

One directory is one sensor. Everything in it is treated as untrusted input.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import os
import re
import stat
import time
from collections import deque
from pathlib import Path

from talos.web.model import Sensor, alert_from_eve, flow_from_zeek

log = logging.getLogger(__name__)

CHUNK = 256 * 1024  # most bytes read before yielding to the event loop
CHUNKS_PER_POLL = 4
BACKLOG_BYTES = 4 * 1024 * 1024  # how far back the first read may start
BACKLOG_CONN = 2000
MAX_LINE = 1024 * 1024
MAX_STATE_BYTES = 64 * 1024
MARK = 4096  # wider than a record, so it holds a timestamp and uid
ALERTS_PER_YIELD = 100  # fewer than a subscriber queue holds
# How `talos sensor` (and Zeek) name a rotated file: conn.2026-01-31-10-00-00.log
STAMP = r"\.\d{4}(-\d\d){5}"
MTIME_SLACK = 0.1  # file times come from a coarser clock than time.time()
HEARTBEAT_FRESH_S = 10


def _open(path: Path) -> int:
    # O_NONBLOCK so that a FIFO planted under a log name cannot hang the loop.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(0, "not a regular file")
    return fd


class _Tail:
    """Follows one NDJSON file through truncation and rotation."""

    def __init__(self, path: Path, backlog_lines: int, rotations: bool = True):
        # A log can be created and renamed away between two polls. Such a file is
        # found by name; `since` keeps older ones, a backlog, from being read.
        self.rotated_name = re.compile(
            re.escape(path.stem) + STAMP + re.escape(path.suffix)) if rotations else None
        self.since = time.time() - MTIME_SLACK
        self.opened: deque = deque(maxlen=64)  # (device, inode) awaiting their new name
        self.seen: set[str] = set()  # rotated names dealt with
        self.path = path
        self.backlog_lines = backlog_lines
        self.fd: int | None = None
        self.error: str | None = None
        self.bad = 0
        self.initial = True  # until the file has been seen absent or opened
        self._reset()

    def _reset(self) -> None:
        self.pos = 0
        self.buf = b""
        self.mark = b""  # bytes just before pos, to notice a rewrite in place
        self.skipping = False  # discarding up to the next newline

    def reject(self, why: str) -> None:
        if not self.bad:
            log.warning("%s: skipping malformed lines (%s)", self.path, why)
        self.bad += 1

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    async def _open_current(self) -> None:
        try:
            fd = _open(self.path)
        except FileNotFoundError:
            self.initial = False
            self.error = None
            return
        except OSError as exc:
            self.error = exc.strerror
            return
        self.close()
        self.fd = fd
        info = os.fstat(fd)
        self.opened.append((info.st_dev, info.st_ino))
        self.error = None
        self._reset()
        if self.initial:
            self.initial = False
            try:
                await self._seek_backlog()
            except OSError as exc:      # try again, rather than read the file whole
                self.error = exc.strerror
                self.close()
                self.initial = True

    async def _seek_backlog(self) -> None:
        """Start at the last `backlog_lines` lines, never reading the whole file."""
        pos = os.fstat(self.fd).st_size
        floor = max(0, pos - BACKLOG_BYTES)
        seen = 0
        while pos > floor:
            size = min(CHUNK, pos - floor)
            pos -= size
            block = os.pread(self.fd, size, pos)
            end = len(block)
            while (end := block.rfind(b"\n", 0, end)) >= 0:
                seen += 1
                if seen > self.backlog_lines:
                    self.pos = pos + end + 1
                    return
            await asyncio.sleep(0)
        self.pos = floor
        self.skipping = floor > 0

    def _rotated(self) -> bool:
        try:
            now = os.stat(self.path)
            old = os.fstat(self.fd)
        except OSError:
            return False
        return (now.st_dev, now.st_ino) != (old.st_dev, old.st_ino)

    def _read(self) -> bytes:
        if self.pos and (
            os.fstat(self.fd).st_size < self.pos
            or os.pread(self.fd, len(self.mark), self.pos - len(self.mark)) != self.mark
        ):
            self._reset()
        data = os.pread(self.fd, CHUNK, self.pos)
        self.pos += len(data)
        self.mark = (self.mark + data[-MARK:])[-MARK:]
        return data

    def _split(self, data: bytes) -> list[bytes]:
        if self.skipping:
            cut = data.find(b"\n")
            if cut < 0:
                return []
            data = data[cut + 1:]
            self.skipping = False
        *lines, self.buf = (self.buf + data).split(b"\n")
        if len(self.buf) > MAX_LINE:
            self.reject("line too long")
            self.buf = b""
            self.skipping = True
        return lines

    async def _unopened(self):
        """Yield the lines of rotated files that were never open under their
        first name. They are closed, so each is read once, whole."""
        try:
            names = os.listdir(self.path.parent)
        except OSError:
            return
        rotated = {name for name in names if self.rotated_name.fullmatch(name)}
        self.seen &= rotated
        for name in sorted(rotated - self.seen):
            try:
                fd = _open(self.path.parent / name)
            except FileNotFoundError:
                continue
            except OSError as exc:
                self.error = exc.strerror
                continue
            try:
                info = os.fstat(fd)
                self.seen.add(name)
                if (info.st_dev, info.st_ino) in self.opened:
                    self.opened.remove((info.st_dev, info.st_ino))
                    continue
                if info.st_mtime < self.since:
                    continue
                pos, rest = 0, b""
                while data := os.pread(fd, CHUNK, pos):
                    pos += len(data)
                    *lines, rest = (rest + data).split(b"\n")
                    if len(rest) > MAX_LINE:
                        self.reject("line too long")
                        rest = b""
                    if lines:
                        yield lines
                    await asyncio.sleep(0)
                if rest:
                    yield [rest]
            except OSError as exc:
                self.error = exc.strerror
            finally:
                os.close(fd)

    async def batches(self):
        """Yield lists of complete lines: rotated files missed since the last
        poll, then at most CHUNKS_PER_POLL reads of the current one."""
        if self.rotated_name:
            async for lines in self._unopened():
                yield lines
        if self.fd is None:
            await self._open_current()
        for _ in range(CHUNKS_PER_POLL):
            if self.fd is None:
                return
            # Checked before reading: what was written before a rename is then
            # certainly covered by the read that finds the old file's end.
            rotated = self._rotated()
            try:
                data = self._read()
            except OSError as exc:
                self.error = exc.strerror
                if rotated:     # the old file is unreadable: move on to the new one
                    self.close()
                return
            self.error = None
            lines = self._split(data)
            finished = rotated and len(data) < CHUNK
            if finished and self.buf:
                lines.append(self.buf)  # no more is coming for this line
                self.buf = b""
            if lines:
                yield lines
            await asyncio.sleep(0)
            if finished:
                old = self.fd
                await self._open_current()
                if self.fd == old:  # the replacement cannot be opened yet
                    return
            elif len(data) < CHUNK:
                return

    def records(self, lines: list[bytes]):
        for line in lines:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                self.reject("not JSON")
                continue
            if isinstance(record, dict):
                yield record
            else:
                self.reject("not a JSON object")


def _text(value, limit: int = 200) -> str | None:
    if isinstance(value, str) and value.strip() and value.isprintable():
        return value.strip()[:limit]
    return None


def _number(value) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            number = float(value)
        except OverflowError:
            return None
        if math.isfinite(number) and number >= 0:
            return number
    return None


def _strings(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return [text for item in value[:64] if (text := _text(item, 64))]


def _networks(value) -> list[str]:
    good = []
    for item in _strings(value):
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        good.append(item)
    return good


class _Directory:
    """One log directory and the sensor it stands for."""

    def __init__(self, path: Path):
        self.path = path
        self.conn = _Tail(path / "conn.log", BACKLOG_CONN)
        # A line count does not limit these; BACKLOG_BYTES does.
        self.eve = _Tail(path / "eve.json", BACKLOG_BYTES)
        self.loss = _Tail(path / "capture_loss.log", 1, rotations=False)
        self.id: str | None = None  # fixed at first publish; flow ids depend on it
        self.duplicate_of: str | None = None
        self.meta: dict = {}  # last sensor.json that parsed
        self.meta_problem: str | None = None
        self.capture_loss: float | None = None

    def read_meta(self) -> None:
        self.meta_problem = None
        try:
            fd = _open(self.path / "sensor.json")
            try:
                raw = os.read(fd, MAX_STATE_BYTES)
            finally:
                os.close(fd)
            meta = json.loads(raw)
            if not isinstance(meta, dict):
                raise ValueError
        except FileNotFoundError:
            self.meta = {}
            self.meta_problem = "no heartbeat file: logs only"
        except OSError as exc:
            self.meta_problem = f"cannot read sensor.json: {exc.strerror}"
        except (ValueError, RecursionError):
            self.meta_problem = "sensor.json is corrupt"
        else:
            self.meta = meta

    def claim_id(self, taken: set[str]) -> None:
        wanted = _text(self.meta.get("id"), 64) or self.path.resolve().name or "sensor"
        chosen, n = wanted, 1
        while chosen in taken:
            n += 1
            chosen = f"{wanted}-{n}"
        if chosen != wanted:
            self.duplicate_of = wanted
        taken.add(chosen)
        self.id = chosen

    def sensor(self) -> Sensor:
        heartbeat = _number(self.meta.get("heartbeat"))
        declared = self.meta.get("state")
        notes = [self.meta_problem]
        state = "down"
        if declared == "stopped":
            notes.append("sensor stopped")
        elif declared == "running" and heartbeat is not None:
            fresh = abs(time.time() - heartbeat) < HEARTBEAT_FRESH_S
            state = "up" if fresh else "stale"
            if not fresh:
                notes.append("heartbeat is old")
        elif self.meta:
            notes.append("sensor.json has no usable state and heartbeat")
        notes.append(_text(self.meta.get("message")))
        if self.duplicate_of:
            notes.append(f"sensor id '{self.duplicate_of}' is used by another directory: "
                         f"shown as '{self.id}'")
        if not os.path.isdir(self.path):
            notes.append("log directory not found")
        for tail in (self.conn, self.eve, self.loss):
            if tail.error:
                notes.append(f"cannot read {tail.path.name}: {tail.error}")
            if tail.bad:
                notes.append(f"{tail.path.name}: {tail.bad} malformed lines skipped")
        tools = _strings(self.meta.get("tools"))
        if not tools:
            tools = [name for name, tail in (("zeek", self.conn), ("suricata", self.eve))
                     if tail.fd is not None]
        return Sensor(
            id=self.id,
            name=_text(self.meta.get("name"), 100) or self.id,
            kind="zeek",
            host=_text(self.meta.get("host")),
            interface=_text(self.meta.get("interface"), 64),
            networks=_networks(self.meta.get("networks")),
            tools=tools,
            state=state,
            started=_number(self.meta.get("started")),
            last_seen=heartbeat,
            flows_total=0,  # the hub owns the three counters
            flows_per_s=0.0,
            alerts_total=0,
            capture_loss=self.capture_loss,
            message="; ".join(note for note in notes if note) or None,
        )

    async def poll(self, hub, taken: set[str]) -> None:
        self.read_meta()
        if self.id is None:
            self.claim_id(taken)
        async for lines in self.loss.batches():
            for record in self.loss.records(lines):
                percent = _number(record.get("percent_lost"))
                if percent is not None:
                    self.capture_loss = percent
        # Before the records: the hub needs the networks to place their hosts.
        hub.update_sensor(self.sensor())
        async for lines in self.conn.batches():
            flows = []
            for record in self.conn.records(lines):
                try:
                    flows.append(flow_from_zeek(record, self.id))
                except Exception as exc:  # untrusted record: never fatal
                    self.conn.reject(str(exc))
            if flows:
                hub.add_flows(flows)
        raised = 0
        async for lines in self.eve.batches():
            for record in self.eve.records(lines):
                try:
                    alert = alert_from_eve(record, self.id)
                except Exception as exc:  # untrusted record: never fatal
                    self.eve.reject(str(exc))
                    continue
                if alert is not None:
                    hub.add_alert(alert)
                    raised += 1
                    if not raised % ALERTS_PER_YIELD:
                        await asyncio.sleep(0)      # let subscribers drain

    def close(self) -> None:
        for tail in (self.conn, self.eve, self.loss):
            tail.close()


class ZeekLogSource:
    mode = "live"

    def __init__(self, log_dirs: list[Path], poll: float = 0.25):
        self.interval = poll
        self._dirs = [_Directory(Path(path)) for path in log_dirs]
        self._ids: set[str] = set()

    async def poll_once(self, hub) -> None:
        for directory in self._dirs:
            await directory.poll(hub, self._ids)

    async def run(self, hub) -> None:
        try:
            while True:
                await self.poll_once(hub)
                await asyncio.sleep(self.interval)
        finally:
            for directory in self._dirs:
                directory.close()
