"""Independent read-back of protected single-file Windows profiles.

The ledger is evidence only. No path, command or permission is imported from
it. The separate native executable enforces the machine authorization.
"""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
import struct

ROOT = Path(r"C:\Program Files\PiAexQA-20261225")
EXECUTOR = ROOT / "PiAex.exe"
IMAGE = "d2a01cb19f97c3d9f7555bfb6b77f49a0e72fd71905ea0287423d09f3ff3e740"
SOURCE = ROOT / "Plug-ins" / "Pi Test.aex"
CONTENT = b"Pi isolated QA AEX; never load into Adobe.\r\n"
DIGEST = sha256(CONTENT).hexdigest()
SIZE = 536


@dataclass(frozen=True)
class Evidence:
    quarantined: bool
    identity: str
    rows: int
    tail: bytes
    receipt: str
    backup: Path | None
    members: tuple[str, ...] = ()


def need(condition):
    if not condition:
        raise ValueError("unverified single-file state")


def key(path, *, folder=False):
    info = path.lstat()
    need(not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    if folder:
        need(stat.S_ISDIR(info.st_mode))
    else:
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return struct.pack("<Q", info.st_dev) + info.st_ino.to_bytes(16, "little")


def read(path, limit):
    original = key(path)
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        need(0 <= size <= limit)
        data = stream.read(size + 1)
    need(len(data) == size and key(path) == original)
    return data


def installed():
    if os.name != "nt":
        return False
    try:
        for parent in reversed(EXECUTOR.parents):
            key(parent, folder=True)
        return sha256(read(EXECUTOR, 4 << 20)).hexdigest() == IMAGE
    except (OSError, ValueError):
        return False


def _ledger(raw, scope, parent, file_id, digest=DIGEST, size=len(CONTENT)):
    need(0 < len(raw) <= 128*SIZE and len(raw) % SIZE == 0)
    previous = bytes(32)
    cycle = (1, 2, 3, 5, 6)
    receipt = plan = copy = original = None
    for i in range(len(raw)//SIZE):
        row = raw[i*SIZE:(i+1)*SIZE]
        step = cycle[i % 5]
        need(row[-64:-32] == previous and sha256(row[:-32]).digest() == row[-32:])
        previous = row[-32:]
        need(struct.unpack_from("<5I", row) == (0x51414631, 1, step, 0x53414631, 1 if step <= 3 else 2))
        need(row[52:152] == scope and row[152:200] == parent + file_id)
        need(row[228:292] == digest.encode() and row[292:324] == sha256(digest.encode()).digest())
        need(int.from_bytes(row[200:208], "little") == size)
        if step == 1:
            receipt = row[36:52]
            original = row[152:292]
            need(row[20:36] == receipt and receipt != bytes(16) and row[332:472] == bytes(140))
        need(row[36:52] == receipt and row[152:292] == original)
        if step in (1, 5):
            plan = row[12:332]
        need(row[12:332] == plan)
        if step == 2:
            copy = row[332:472]
            need(copy[:24] == scope[52:76] and copy[24:48] != file_id and copy[76:] == digest.encode())
            need(int.from_bytes(copy[48:56], "little") == size)
        if step != 1:
            need(row[332:472] == copy)
    need(step in (3, 6))
    return step == 3, previous, receipt.hex(), copy[24:48]


def observe():
    need(installed())
    quarantine = ROOT / "quarantine"
    backup = ROOT / "backup"
    journal = ROOT / "operations.bin"
    app = key(ROOT, folder=True)
    parent = key(SOURCE.parent, folder=True)
    pins = read(ROOT / "test.bin", 120)
    need(len(pins) == 120 and pins[:48] == app + parent and pins[96:] == key(EXECUTOR))
    marker = pins[48:72]
    neighbor = SOURCE.with_name("Neighbor.aex")
    need(pins[72:96] != marker and pins[72:96] == key(neighbor) and read(neighbor, 44) == CONTENT)
    scope = struct.pack("<I", 1) + app + key(quarantine, folder=True) + key(backup, folder=True) + key(journal)
    raw = read(journal, SIZE*128)
    out, tail, receipt, copy = _ledger(raw, scope, parent, marker)
    stored = quarantine / (receipt+".aex")
    saved = backup / (receipt+".bak")
    current, absent = (stored, SOURCE) if out else (SOURCE, stored)
    need(key(current) == marker and read(current, 44) == CONTENT)
    need(key(saved) == copy and read(saved, 44) == CONTENT)
    try:
        absent.lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError("conflicting destination")
    need(read(journal, SIZE*128) == raw)
    return Evidence(out, marker.hex(), len(raw)//SIZE, tail, receipt, saved)


if __name__ == "__main__":
    print(observe())
