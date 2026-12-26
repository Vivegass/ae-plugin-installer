"""W1c local Win32 transport, read-only fixture; one fixed non-elevated test child."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from ae_plugin_installer import broker_ipc as ipc
from ae_plugin_installer.broker_protocol import Denied


def wire(channel, seq=1, **change):
    fields = dict(v=1, channel=channel, seq=seq, op='preview', intent='quarantine',
                  selection=['a'*32], revision='b'*32)
    fields.update(change)
    return json.dumps(fields).encode('ascii')


def test_name_and_permissions_have_no_caller_path_or_create_instance_bit():
    ident = 'a'*32
    assert ipc._name(ident) == r'\\.\pipe\pi-preview-fixture-v1-' + ident
    for bad in (r'\\host\pipe\x', '..', 'a'*33, '', False):
        with pytest.raises(ipc.Unavailable):
            ipc._name(bad)
    assert not (ipc._CLIENT_ACCESS & 4)
    assert ipc._sddl('S-1-5-5-1-2').endswith(';;;OW)')
    with pytest.raises(ipc.Unavailable):
        ipc._sddl('S-1-5-5-1-2)(A;;GA;;;WD)')


def test_peer_policy_binds_held_process_and_logon():
    p = ipc.Stamp(10, 333, 'S-1-5-21-1-2-3-1001', 'S-1-5-5-1-2', 2, 45, False)
    q = replace(p,pid=11,created=444)
    assert ipc._matches(p,q,q.pid,q)
    for wrong in (replace(q,created=446),replace(q,session=3),replace(q,user='S-1-5-18'),
                  replace(q,logon='S-1-5-5-1-3'),replace(q,auth=46),replace(q,elevated=True)):
        assert not ipc._matches(p,q,q.pid,wrong)
    assert not ipc._matches(replace(p,elevated=True),q,q.pid,q)
    assert not ipc._matches(p,q,123,q)


win = pytest.mark.skipif(sys.platform!='win32',reason='Windows local named pipes')


@win
def test_actual_first_instance_is_exclusive_and_inert():
    with ipc.PreviewServer() as server:
        assert server.nonce != server.channel
        with pytest.raises(ipc.Unavailable):
            ipc._create(server.nonce)
        assert not hasattr(server, 'execute')


@win
def test_no_client_obeys_deadline_and_cancellation():
    with ipc.PreviewServer() as server, ipc.held_self() as proc:
        server.bind_client(proc)
        started = time.monotonic()
        with pytest.raises(ipc.Unavailable):
            server.receive(timeout=.05)
        assert time.monotonic()-started < 3
    with ipc.PreviewServer() as server, ipc.held_self() as proc:
        server.bind_client(proc)
        cancel = threading.Event()
        cancel.set()
        with pytest.raises(ipc.Unavailable):
            server.receive(cancel=cancel)


@win
def test_real_local_preview_replay_wrong_kind_and_disconnected_peer():
    with ipc.PreviewServer() as server, ipc.held_self() as proc:
        server.bind_client(proc)
        with ipc.PreviewClient(server.nonce,proc) as client:
            client.send(wire(server.channel))
            assert server.receive().selection == ('a'*32,)
            client.send(wire(server.channel))
            with pytest.raises(Denied):
                server.receive()
    with ipc.PreviewServer() as server, ipc.held_self() as proc:
        server.bind_client(proc)
        with ipc.PreviewClient(server.nonce,proc) as client:
            client.send(wire(server.channel, op='review'))
            with pytest.raises(Denied):
                server.receive()
    with ipc.PreviewServer() as server, ipc.held_self() as proc:
        server.bind_client(proc)
        with ipc.PreviewClient(server.nonce,proc) as client:
            with pytest.raises(ipc.Unavailable):
                client.send(b'0'*8193)
        with pytest.raises(ipc.Unavailable):
            server.receive(timeout=.05)


# Windows venv's python.exe is a redirector; Popen would retain the shim
# instead of the process that actually opens the pipe. Pin the real base
# interpreter, disable site imports, and run exactly this read-only child.
_CHILD = (
    "import json,sys;from ae_plugin_installer.broker_ipc import PreviewClient;"
    "c=PreviewClient(sys.argv[1],int(sys.argv[3]));"
    "c.send(json.dumps(dict(v=1,channel=sys.argv[2],seq=1,op='preview',"
    "intent='quarantine',selection=['a'*32],revision='b'*32)).encode('ascii'));"
    "assert sys.stdin.buffer.readline(8)==b'done\\n';c.close()"
)


@win
def test_two_processes_verify_live_handles_before_transferring_preview():
    with ipc.PreviewServer() as server, ipc.held_self() as parent:
        si = subprocess.STARTUPINFO()
        si.lpAttributeList = {'handle_list':[parent]}
        os.set_handle_inheritable(parent,True)
        try:
            base = Path(sys._base_executable).resolve()
            assert base == Path(sys.base_prefix).resolve()/'python.exe'
            child = subprocess.Popen([str(base),'-B','-S','-c',_CHILD,server.nonce,server.channel,str(parent)],
                                     stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                     cwd=Path.cwd(),startupinfo=si,close_fds=True,
                                     creationflags=subprocess.CREATE_NO_WINDOW)
        finally:
            os.set_handle_inheritable(parent,False)
        try:
            assert child.pid != os.getpid()
            server.bind_client(int(child._handle))  # trusted spawn result, not a PID from the wire
            assert server.receive(timeout=8).op == 'preview'
            _, err = child.communicate(b'done\n',timeout=5)
            assert child.returncode==0, err
        finally:
            if child.poll() is None:
                child.stdin.close()
                child.wait(timeout=5)

