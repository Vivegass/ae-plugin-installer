"""W2c: native NTFS *fixture only*. No existing directory/path/Adobe profile can be adopted.
Moving a directory with open child handles can be refused; a parent handle is NOT a tree seal.
Desktop admission and whole-desktop host state, security-complete backup and crash recovery
are NOT supplied by this fixture. Do not bind this class to a production command.
"""
from __future__ import annotations

import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import struct
import uuid
import xml.etree.ElementTree as ET

from .win_targets import (FixtureVolume, _DIR, _READ, _EDIT, _IO, _Rename, _Standard,
                          _Basic, _basename, _check, NativeUnavailable, TargetConflict)

_LIMIT = 256 * 1024
_ENTRIES = 64
_DEPTH = 8
_NAME = "org.example.piFixture"
_XML = (b'<ExtensionManifest Version="7.0" ExtensionBundleId="org.example.piFixture">'
        b'<ExtensionList><Extension Id="org.example.piFixture.panel" Version="1.0.0"/>'
        b'</ExtensionList></ExtensionManifest>')


def _wire(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _children(w, directory):
    # FILE_FULL_DIR_INFO: next offset, attributes, name size, filename at offset 68.
    entries = {}
    for batch in range(_ENTRIES + 1):
        buf = C.create_string_buffer(16384)
        if not w.info(directory, 14 if batch else 15, buf, len(buf)):
            if C.get_last_error() == 18:  # ERROR_NO_MORE_FILES
                return dict(sorted(entries.items()))
            raise NativeUnavailable("directory enumeration failed")
        pos = 0
        while True:
            _check(pos + 68 <= len(buf), "truncated directory record")
            nxt, = struct.unpack_from("<I", buf, pos)
            attrs, size = struct.unpack_from("<II", buf, pos + 56)
            _check(0 < size <= 510 and size % 2 == 0 and pos + 68 + size <= len(buf),
                   "invalid directory record")
            name = bytes(buf[pos+68:pos+68+size]).decode("utf-16-le")
            if name not in (".", ".."):
                _basename(name)
                _check(not attrs & 0x400 and name.casefold() not in {n.casefold() for n in entries}
                       and len(entries) < _ENTRIES, "non-ordinary, ambiguous or oversized tree")
                entries[name] = bool(attrs & 0x10)
            if not nxt:
                break
            _check(nxt % 8 == 0 and nxt >= 68 + size and pos + nxt < len(buf), "bad directory offset")
            pos += nxt
    raise TargetConflict("oversized directory enumeration")


def _plain_directory(w, h):
    # FileStreamInformation: an ordinary NTFS directory returns success and ZERO stream bytes;
    # reject named streams, query failures and unsupported directory attributes.
    info = C.WinDLL("ntdll").NtQueryInformationFile
    info.argtypes = [W.HANDLE, C.POINTER(_IO), C.c_void_p, W.ULONG, W.ULONG]
    info.restype = C.c_int32
    io = _IO()
    data = C.create_string_buffer(4096)
    _check(info(h, C.byref(io), data, len(data), 22) == 0 and io.information == 0,
           "directory streams unsupported")
    attrs = w.get(h, 0, _Basic()).attrs
    _check(attrs & 0x10 and not attrs & ~(0x10 | 0x20), "unsupported directory attributes")


def _manifest_valid(data):
    _check(len(data) <= 65536, "oversized fixture CEP manifest")
    # UTF-8 only; disallow DTD/entity declarations before passing XML to any parser.
    text = data.decode("utf-8-sig")
    _check("<!" not in text and "\x00" not in text, "unexpected XML declaration")
    node = ET.fromstring(text)
    _check(node.tag == "ExtensionManifest" and node.get("ExtensionBundleId") == _NAME and
           [e.get("Id") for e in node.findall("./ExtensionList/Extension")] == [_NAME + ".panel"],
           "wrong fixture CEP identity")


@contextmanager
def _handle(w, parent, name, **kwargs):
    h = w.relative(parent, name, **kwargs)
    try:
        yield h
    finally:
        if h: w.close(h)


def _owned(w, h, sid, expected, *, directory=False):
    _check(expected is not None and w.identity(h) == expected, "not a minted object identity")
    descriptor, digest = w.descriptor(h)
    _check(w.security_matches(descriptor, sid, directory=directory, policy="owner"),
           "not the exact fixture owner policy")
    return digest


def _snapshot(w, root, sid, minted):
    rows, contents, seen, total = [], {}, set(), 0

    def walk(h, path, depth):
        nonlocal total
        _check(depth <= _DEPTH and len(rows) < _ENTRIES, "tree exceeds manifest budget")
        acl = _owned(w, h, sid, minted.get(path), directory=True)
        _plain_directory(w, h)
        ident = w.identity(h)
        _check(ident not in seen, "duplicate directory")
        seen.add(ident)
        rows.append((path, "d", ident, acl))
        children = _children(w, h)
        prefix = path + "/" if path else ""
        expected = {key[len(prefix):] for key in minted if key.startswith(prefix) and key != path
                    and "/" not in key[len(prefix):]}
        _check(set(children) == expected, "fixture namespace differs before descent")
        for name, directory in children.items():
            rel = path + "/" + name if path else name
            _check(len(rows) < _ENTRIES and len(rel) <= 512, "tree too large")
            with _handle(w, h, name, kind="dir" if directory else "file",
                         access=_READ | (_DIR if directory else 0), share=1) as child:
                _owned(w, child, sid, minted.get(rel), directory=directory)
                if directory:
                    walk(child, rel, depth + 1)
                    continue
                size = w.get(child, 1, _Standard()).size
                _check(0 <= size <= _LIMIT - total, "tree byte budget exceeded")
                total += size
                state = w.file_state(child)[0]
                _check(state.proof.size == size and state.proof.identity not in seen, "ambiguous file")
                seen.add(state.proof.identity)
                data = w.read_verified_bytes(child, state, size)
                rows.append((rel, "f", state.proof.identity, state.security, size,
                             state.proof.sha256, state.created, state.written, state.attrs))
                contents[rel] = data.hex()
                _owned(w, child, sid, minted[rel])

    walk(root, "", 0)
    _check("CSXS/manifest.xml" in contents, "no CSXS/manifest.xml")
    _manifest_valid(bytes.fromhex(contents["CSXS/manifest.xml"]))
    return tuple(rows), contents


def _rename(w, h, parent, name):
    # FILE_RENAME_INFORMATION, NT class 10; this fixture only moves between two minted parents.
    raw = _basename(name)
    buf = C.create_string_buffer(max(C.sizeof(_Rename), _Rename.name.offset + len(raw) + 2))
    r = _Rename.from_buffer(buf)
    r.replace, r.parent, r.size = 0, parent, len(raw)
    C.memmove(C.addressof(buf) + _Rename.name.offset, raw, len(raw))
    io = _IO()
    status = w.ntset(h, C.byref(io), buf, len(buf), 10)
    if status != 0:
        raise TargetConflict("NTFS refused directory rename: %08x" % (status & 0xffffffff))


@dataclass(frozen=True, eq=False)
class FixtureConsent:
    operation: str
    label: str
    identity: str
    digest: str
    file_count: int
    directory_count: int


class CepDirectoryFixture:
    """One synthetic CEP package; one successful quarantine and one inverse rename per lifetime."""
    def __init__(self):
        self.v = FixtureVolume()
        self.w = self.v._w
        self.slot = "slot-" + uuid.uuid4().hex
        self.location, self.ticket, self.baseline, self.phase = "live", None, None, "fresh"
        self.ids, self.artifacts, self.stamps = {}, {}, {}
        self.cleaned = False
        self.temp_id = self.w.identity(self.v._temp_parent)
        try:
            with self._panel("live", create=True) as p:
                self.ids[""] = self.w.identity(p)
                with _handle(self.w, p, "CSXS", kind="dir", create=True, access=_DIR) as child:
                    self.ids["CSXS"] = self.w.identity(child)
                    self._seed(child, "manifest.xml", _XML, "CSXS/manifest.xml")
                self._seed(p, "index.html", b"<p>Synthetic CEP fixture</p>", "index.html")
        except BaseException:
            self.close()
            raise

    def _seed(self, parent, name, data, rel):
        with _handle(self.w, parent, name, create=True, access=_EDIT, share=1) as f:
            self.ids[rel] = self.w.identity(f)
            self.w.put(f, data)

    def _panel(self, loc, *, create=False, move=False, missing=False):
        return _handle(self.w, self.v._dirs[loc], _NAME if loc=="live" else self.slot,
                       kind="dir", access=_DIR | _READ | (0x10000 if move else 0),
                       create=create, missing=missing, share=1 if move else 7)

    def _store(self, name, data):
        with _handle(self.w, self.v._dirs["copies"], name, create=True, access=_EDIT, share=1) as f:
            self.artifacts[name] = self.w.identity(f)
            self.w.put(f, data)  # FlushFileBuffers
        self._verify_store(name, data)
        self.stamps[name] = len(data), sha256(data).hexdigest()

    def _verify_store(self, name, data):
        with _handle(self.w, self.v._dirs["copies"], name, share=1) as f:
            _owned(self.w,f,self.v.sid,self.artifacts.get(name))
            _check(self.w.get(f, 1, _Standard()).size == len(data), "artifact length changed")
            state = self.w.file_state(f)[0]
            _check(self.w.read_verified_bytes(f, state, len(data)) == data, "artifact content changed")

    def _audit_stamps(self, copies):
        """Check exact minted identities/policies before any artifact-body read."""
        _check(set(self.artifacts) == set(self.stamps), "incomplete fixture artifact")
        for name,(size,digest) in self.stamps.items():
            with _handle(self.w,copies,name,share=1) as h:
                _owned(self.w,h,self.v.sid,self.artifacts.get(name))
                _check(self.w.get(h,1,_Standard()).size == size, "artifact length changed")
                _check(self.w.file_state(h)[0].proof.sha256 == digest, "artifact content changed")
                _owned(self.w,h,self.v.sid,self.artifacts[name])

    def preview(self, operation):
        self.v._check()
        _check((operation, self.phase, self.location) in
               (("quarantine", "fresh", "live"), ("restore", "quarantined", "vault")),
               "operation unavailable")
        if operation=="restore":
            try: self._audit_stamps(self.v._dirs["copies"])
            except (NativeUnavailable, TargetConflict, OSError):
                self.phase = "needs_review"
                raise
        with self._panel(self.location) as p:
            rows, _ = _snapshot(self.w, p, self.v.sid, self.ids)
        digest = sha256(_wire(rows)).hexdigest()
        _check(dict((row[0], row[2]) for row in rows) == self.ids, "not the minted fixture tree")
        if self.baseline is not None:
            _check(digest == self.baseline, "tree no longer matches quarantine")
        self.ticket = FixtureConsent(operation, _NAME, self.ids[""], digest,
                                     sum(r[1]=="f" for r in rows), sum(r[1]=="d" for r in rows))
        return self.ticket

    def apply(self, ticket, *, approved, fixture_hosts):
        self.v._check()
        _check(type(ticket) is FixtureConsent and ticket is self.ticket, "wrong or consumed preview")
        self.ticket = None
        _check(approved is True and fixture_hosts == "closed", "consent or fixture host barrier failed")
        src, dst = self.location, "vault" if self.location=="live" else "live"
        opname = "quarantine" if src == "live" else "restore"
        _check(ticket.operation == opname and self.phase == ("fresh" if src=="live" else "quarantined"),
               "stale transaction phase")
        with self._panel(src, move=True) as panel:
            rows, data = _snapshot(self.w, panel, self.v.sid, self.ids)
            digest = sha256(_wire(rows)).hexdigest()
            _check(digest == ticket.digest and self.w.identity(panel) == ticket.identity, "selection changed")
            blob = _wire({"version": 1, "rows": rows, "content": data})
            with self._panel(dst, missing=True) as present:
                _check(present is None, "destination occupied")
            # This single-use fixture does not attempt automated recovery/retry on exceptions after prepare.
            self.phase = "needs_review"
            if src == "live":
                self._store("backup.json", blob)
            else:
                self._audit_stamps(self.v._dirs["copies"])
            self._verify_store("backup.json", blob)
            journal = {"source": src, "target": dst, "name": _NAME, "slot": self.slot, "id": ticket.identity,
                       "digest": digest, "backup": sha256(blob).hexdigest(),
                       "parents": [self.v._pinned[src],self.v._pinned[dst]]}
            self._store(opname+"-prepared.json", _wire(journal))
            _check(_snapshot(self.w, panel, self.v.sid, self.ids)[0] == rows, "tree changed before move")
            _rename(self.w, panel, self.v._dirs[dst], self.slot if dst=="vault" else _NAME)
            self.location = dst
            with self._panel(src, missing=True) as old, self._panel(dst) as new:
                _check(old is None and self.w.identity(new)==ticket.identity and
                       _snapshot(self.w, new, self.v.sid, self.ids)[0] == rows, "post-move identity or tree changed")
            self._store(opname+"-verified.json", _wire(journal))
            self.baseline = digest
            self.phase = "quarantined" if dst=="vault" else "restored"
            return self.phase

    def close(self):
        """Release handles, never delete evidence. No automatic replay, rollback, or cleanup."""
        if self.v._closed: return
        self.ticket = None
        self.v._closed = True
        for h in reversed(tuple(self.v._dirs.values())):
            self.w.close(h)
        self.v._chain.close()

    @contextmanager
    def _reopen_fixture(self, *, cleanup=False):
        """In-process minted receipt only. No path, plan or on-disk JSON is accepted as authority."""
        v, w = self.v, self.w
        _check(v._closed and not self.cleaned and w.principal()==v.sid, "closed evidence not available")
        with ExitStack() as st:
            # Previously minted LocalAppData/Temp/UUID. Re-pin the local NTFS temp identity;
            # never follow links, open another user's profile or search for a relocated folder.
            base = v._path
            root = w.create(base.anchor, _DIR, 7, None, 3, 0x02200000, None)
            w.ok(root not in (None,W.HANDLE(-1).value),"open original drive")
            st.callback(w.close,root)
            parent=root
            for comp in base.parent.parts[1:]:
                parent=st.enter_context(_handle(w,parent,comp,kind="dir",access=_DIR,share=3))
            _check(w.identity(parent)==self.temp_id, "fixture temp identity changed")
            def enter(parent, name, key):
                h=st.enter_context(_handle(w,parent,name,kind="dir",access=_DIR|_READ|
                                           (0x10000 if cleanup else 0),share=7 if cleanup else 3))
                _owned(w,h,v.sid,v._pinned[key],directory=True)
                return h
            top=enter(parent,v._root_name,"base")
            dirs={key: enter(top,key,key) for key in ("live","vault","copies")}
            dirs["base"]=top
            yield dirs

    def review_after_close(self):
        """Non-mutating observation only; no restart/recovery or replay can be authorized here."""
        with self._reopen_fixture() as dirs:
            self._audit_stamps(dirs["copies"])
            found=[]
            for loc,name in (("live",_NAME),("vault",self.slot)):
                with _handle(self.w,dirs[loc],name,kind="dir",access=_DIR|_READ,missing=True) as p:
                    if p:
                        _snapshot(self.w,p,self.v.sid,self.ids)
                        found.append(loc)
            _check(len(found)==1,"could not identify exactly one panel")
            return {"phase":self.phase,"observed":found[0],"records":tuple(sorted(self.stamps))}

    def cleanup_fixture(self):
        """Explicit test teardown; never a recovery action. Delete only matching minted IDs/DACLs."""
        self.close()
        if self.cleaned: return
        w, sid = self.w, self.v.sid
        def erase(h):
            yes=C.c_ubyte(1)
            w.ok(w.setinfo(h,4,C.byref(yes),1),"dispose known fixture")
        def drop(parent,name,ident,directory=False):
            with _handle(w,parent,name,kind="dir" if directory else "file",
                         access=(_DIR if directory else _READ)|0x10000, missing=True) as h:
                if h:
                    _owned(w,h,sid,ident,directory=directory)
                    erase(h)
        with self._reopen_fixture(cleanup=True) as dirs:
            _check(set(_children(w,dirs["base"]))=={"live","vault","copies"}, "unknown fixture root member")
            _check(set(_children(w,dirs["copies"]))<=set(self.artifacts), "unknown evidence in fixture")
            for loc,name in (("live",_NAME),("vault",self.slot)):
                _check(set(_children(w,dirs[loc]))<={name}, "unknown panel in fixture")
                with _handle(w,dirs[loc],name,kind="dir",access=_DIR|_READ,missing=True) as p:
                    if not p: continue
                    _owned(w,p,sid,self.ids.get(""),directory=True)
                    _check(set(_children(w,p))<={"CSXS","index.html"}, "unknown panel member")
                    with _handle(w,p,"CSXS",kind="dir",access=_DIR|_READ,missing=True) as d:
                        if d:
                            _owned(w,d,sid,self.ids.get("CSXS"),directory=True)
                            _check(set(_children(w,d))<={"manifest.xml"}, "unknown manifest member")
                            drop(d,"manifest.xml",self.ids.get("CSXS/manifest.xml"))
                    drop(p,"CSXS",self.ids.get("CSXS"),True)
                    drop(p,"index.html",self.ids.get("index.html"))
                drop(dirs[loc],name,self.ids.get(""),True)
            for name,ident in self.artifacts.items():
                drop(dirs["copies"],name,ident)
            for key in ("copies","vault","live"):
                erase(dirs[key])
            # delete-pending children disappear only *after* handle release
        with ExitStack() as st:
            # Reopen by the exact same fixed local chain; children were disposed independently.
            base=self.v._path
            p=w.create(base.anchor,_DIR,7,None,3,0x02200000,None)
            w.ok(p not in (None,W.HANDLE(-1).value),"open cleanup drive")
            st.callback(w.close,p)
            for comp in base.parent.parts[1:]:
                p=st.enter_context(_handle(w,p,comp,kind="dir",access=_DIR,share=3))
            _check(w.principal()==sid and w.identity(p)==self.temp_id,"cleanup temp identity changed")
            drop(p,self.v._root_name,self.v._pinned["base"],True)
        self.cleaned=True

    def __enter__(self): return self
    def __exit__(self, *exc): self.close()
