"""One read-only, standalone subprocess fixture (NOT part of default pytest)."""
import os
from pathlib import Path
import re
import sys
from contextlib import contextmanager, ExitStack


def deny_writes(event,args):
    if (event.startswith(("winreg.","socket.","subprocess.")) or event in
            {"os.system","os.startfile","os.remove","os.rename","os.mkdir","os.rmdir","os.link","os.symlink"}):
        raise RuntimeError("child IO not allowed")
    if event=="open":
        mode=args[1] or ""
        flags=args[2] if len(args)>2 else 0
        if any(c in mode for c in "wax+") or flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
            raise RuntimeError("child write refused")
sys.addaudithook(deny_writes)


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode):
        raise RuntimeError("isolated read-only child required")
    root=Path(sys.argv[1]); identity=sys.argv[2]; operation=sys.argv[3]
    stage=Path(__file__).resolve().parents[1]
    if (len(sys.argv)!=4 or Path.cwd()!=stage or root.parent!=stage.parent or not root.is_absolute() or
            not re.fullmatch("pi07-[a-f0-9]{32}",root.name) or root!=Path(os.environ["TEMP"]) or
            root!=Path(os.environ["TMP"]) or not re.fullmatch(r"win:[0-9a-f]+:[0-9a-f]{32}",identity) or
            not re.fullmatch("op-[0-9a-f]{32}",operation)):
        raise RuntimeError("unapproved fixture")
    sys.path.insert(0,str(stage))
    from ae_plugin_installer import native_ae_scope as w0, native_ae_read as r
    from ae_plugin_installer import native_user_history as h, saved_effect_key_write as writer
    @contextmanager
    def synthetic(w):
        with ExitStack() as st:
            pins=w0._Pins(w,st)
            if w.identity(pins.dir(root))!=identity: raise RuntimeError("fixture identity changed")
            local=root/"copies"/"AppData"/"Local";pins.dir(local)
            sid,tag=r._token(w);session,luid=tag.removeprefix("session-").split("-logon-")
            yield h._Scope(sid,session+":"+luid,local)
    h._authority=synthetic
    observed=writer.current_user_saved_keys().inspect_recovery()
    if len(observed)!=1 or observed[0].operation!=operation or observed[0].phase!="needs_review" or not observed[0].backup_verified or observed[0].can_execute:
        raise RuntimeError("recovery inspection mismatch")
    print("READONLY_RECOVERY_VERIFIED")

if __name__=="__main__": main()
