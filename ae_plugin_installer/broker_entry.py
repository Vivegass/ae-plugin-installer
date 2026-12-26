"""Read-only W1b helper entry. No IPC, dispatch, elevation or install command.

An external trusted installer/launcher must verify the protected entire onedir
BEFORE it could ever run elevated: Python and its dependencies are loaded before
this entry point. This executable is currently a standard-user status probe only.
"""
import ctypes as C
import ntpath
import sys

from ae_plugin_installer.broker_protocol import verified_deployment

UNVERIFIED = 'unavailable: deployment unverified'
NO_TRANSPORT = 'unavailable: transport not implemented'
# Read, list, execute, synchronize, read security descriptor. Anything not
# explicitly read-only (including generic all/write and deletion) fails.
_READ_MASK = 0x80000000 | 0x20000000 | 0x1200a9


def restricted_acl(admin_owner, entries):
    """Conservative policy for ONE handle; never proof of a protected tree.

    Only LocalSystem and BUILTIN Administrators may be owners or write trustees.
    Unknown ACE forms, including callback/object ACEs, are not interpreted.
    Inherited/inherit-only allow ACEs are included conservatively for directories.
    """
    if admin_owner is not True or type(entries) is not tuple or len(entries) > 1024:
        return False
    for ace in entries:
        if type(ace) is not tuple or len(ace) != 3:
            return False
        kind, admin, mask = ace
        if (type(kind) is not int or kind not in (0, 1) or type(admin) is not bool
                or type(mask) is not int or not 0 <= mask < 2**32):
            return False
        if kind == 0 and not admin and mask & ~_READ_MASK:
            return False
    return True


def _dll(name):
    return C.WinDLL(name, winmode=0x800, use_last_error=True)  # search System32 only


def _fn(dll, name, returns, *arguments):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = arguments, returns
    return fn


def observe_acl(handle):
    """Observe owner + DACL of a *held* file/directory handle with READ_CONTROL.
    Never opens a path. NULL/absent DACL is represented by None, never empty ACL.
    Unsupported entries remain visible to the rejecting policy. No ACL changes.
    """
    if sys.platform != 'win32' or type(handle) is not int or not 0 < handle < 2**(C.sizeof(C.c_void_p)*8)-1:
        raise OSError('invalid handle')
    adv, kernel = _dll('advapi32'), _dll('kernel32')
    P, U = C.c_void_p, C.c_uint32
    PP = C.POINTER(P)
    info = _fn(adv, 'GetSecurityInfo', U, P, C.c_int, U, PP, PP, PP, PP, PP)
    free = _fn(kernel, 'LocalFree', P, P)
    known = _fn(adv, 'IsWellKnownSid', C.c_int, P, C.c_int)
    valid = _fn(adv, 'IsValidSid', C.c_int, P)
    acl_info = _fn(adv, 'GetAclInformation', C.c_int, P, P, U, C.c_int)
    get_ace = _fn(adv, 'GetAce', C.c_int, P, U, PP)
    owner, dacl, descriptor = P(), P(), P()
    rc = info(handle, 1, 0x5, C.byref(owner), None, C.byref(dacl), None, C.byref(descriptor))
    if rc:
        raise OSError(rc, 'cannot read handle security')
    try:
        if not descriptor or not owner or not valid(owner):
            raise OSError('incomplete security descriptor')
        def is_admin(sid):
            return bool(known(sid, 22) or known(sid, 26))  # WinLocalSystem / WinBuiltinAdministrators
        privileged_owner = is_admin(owner)
        if not dacl:
            return privileged_owner, None
        size = (U * 3)()  # ACL_SIZE_INFORMATION {AceCount, AclBytesInUse, AclBytesFree}
        if not acl_info(dacl, C.byref(size), C.sizeof(size), 2) or size[0] > 1024:
            raise OSError('unsupported ACL')
        entries = []
        for i in range(size[0]):
            ace = P()
            if not get_ace(dacl, i, C.byref(ace)) or not ace:
                raise OSError('cannot read ACE')
            hdr = C.string_at(ace, 4)
            kind, length = hdr[0], int.from_bytes(hdr[2:4], 'little')
            if kind not in (0, 1):
                entries.append((kind, False, 0))
                continue
            if length < 16:
                raise OSError('truncated ACE')
            first = C.string_at(ace, 16)
            if 16 + first[9]*4 > length or not valid(ace.value + 8):
                raise OSError('invalid ACE SID')
            entries.append((kind, is_admin(ace.value + 8), int.from_bytes(first[4:8], 'little')))
        return privileged_owner, tuple(entries)
    finally:
        free(descriptor)


def _at_installed_location():
    """A lexical *negative* filter, not an affirmative security boundary."""
    if sys.platform != 'win32':
        return False
    P, U = C.c_void_p, C.c_uint32
    shell, ole, kernel = _dll('shell32'), _dll('ole32'), _dll('kernel32')
    folder = _fn(shell, 'SHGetKnownFolderPath', C.c_int32, P, U, P, C.POINTER(P))
    free = _fn(ole, 'CoTaskMemFree', None, P)
    current = _fn(kernel, 'GetModuleFileNameW', U, P, C.c_wchar_p, U)
    guid = (C.c_ubyte * 16).from_buffer_copy(bytes.fromhex('b6635e90bfc14e49b29c65b732d3d21a'))
    root = P()
    try:
        if folder(C.byref(guid), 0x4000, None, C.byref(root)) != 0 or not root:  # DONT_VERIFY
            return False
        installed = ntpath.join(C.wstring_at(root), 'Pi', 'Broker', 'pi-broker.exe')
    finally:
        if root:
            free(root)
    buf = C.create_unicode_buffer(32768)
    length = current(None, buf, len(buf))
    return bool(0 < length < len(buf) and ntpath.normcase(buf.value) == ntpath.normcase(installed))


def inspection_status(independent_pin=None, observed_tree=None):
    """Broker-process adapters only; no wire/argv/env reinterpretation. No success exit."""
    if not callable(independent_pin) or not callable(observed_tree):
        return UNVERIFIED
    try:
        return NO_TRANSPORT if verified_deployment(independent_pin(), observed_tree()) else UNVERIFIED
    except Exception:
        return UNVERIFIED


def main(args=None):
    args = sys.argv[1:] if args is None else args
    if args not in ([], ['--status']):
        print('usage: pi-broker [--status]')
        return 64
    if not getattr(sys, 'frozen', False):
        reason = 'unavailable: not a packaged helper'
    else:
        try:
            expected_location = _at_installed_location()
        except OSError:
            expected_location = False
        reason = inspection_status() if expected_location else 'unavailable: outside protected install location'
    print(reason)
    return 78  # neither a local build nor a matching path makes this executable an enabled worker


if __name__ == '__main__':
    raise SystemExit(main())

