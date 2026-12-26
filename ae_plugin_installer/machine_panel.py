"""Bounded CEP tree representation shared with native/panel_tree.hpp.

The client computes evidence only. Elevated code reads every object afresh
under its own handles and compares the entire tree against its build pin.
"""
import os
from pathlib import Path
import re
import stat
import struct
from xml.parsers.expat import ExpatError

from .single_aex import key, read, need
from .native_cep_admission import _xml
from .user_history_store import Unavailable

LIMIT = 32 << 20


def capture(folder: Path, bundle: str):
    entries = {}
    manifest = None
    size = 0

    def visit(base, prefix, depth):
        nonlocal size, manifest
        need(depth <= 12)
        key(base, folder=True)
        with os.scandir(base) as children:
            for entry in children:
                name = entry.name
                need(len(entries) < 8192 and re.fullmatch(r"[a-zA-Z0-9_.@-][a-zA-Z0-9_ .+'()@-]{0,95}", name)
                     and not name.endswith((".", " ")) and " ." not in name and not Path(name).is_reserved())
                path = base / name
                part = prefix + name
                is_dir = stat.S_ISDIR(path.lstat().st_mode)
                ident = key(path, folder=is_dir)
                body = b"" if is_dir else read(path, LIMIT-size)
                need(key(path, folder=is_dir) == ident)
                if part == "CSXS/manifest.xml":
                    manifest = body
                data = part.encode("ascii") + b"\0" + bytes([is_dir]) + ident + struct.pack("<I", len(body)) + body
                size += len(data)
                need(size <= LIMIT)
                entries[part] = data
                if is_dir:
                    visit(path, part + "/", depth + 1)

    visit(folder, "", 0)
    need(manifest and len({name.lower() for name in entries}) == len(entries))
    try:
        need(_xml(manifest, allow_schema_instance=True) == (bundle, ("AEFT",)))
    except (Unavailable, ExpatError) as error:
        raise ValueError("unverified AE-only CEP manifest") from error
    return b"".join(entries[k] for k in sorted(entries)), tuple(sorted(entries))
