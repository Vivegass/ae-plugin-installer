"""One allowlisted read-only child, outside ordinary pytest. Holds a synthetic NTFS tree."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import pytest

root=Path(__file__).resolve().parents[1]
assert Path.cwd()==root
sys.path.insert(0,str(root))
sys.path.insert(0,str(root/"tests"))
sys.meta_path[:]=[f for f in sys.meta_path if "__editable__" not in getattr(f,"__module__","")]
from ae_plugin_installer import saved_effect_key_write as w
from test_native_ae_scope import tree
from test_saved_effect_key_write import sandbox,apply
base=Path(sys.base_prefix)/"python.exe"
reader=root/"tests"/"w4_recovery_reader.py"
pins={base:"4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a",
      reader:"ab453084cf1a230e01896ac316feefb8ff54cb514a5f6559e6c9a902598f7dcb",
      root/"ae_plugin_installer"/"saved_effect_key_write.py":"a60c63f410d9ae3ed5ee6fe110139872123e951b8eab271b0fe6acc9f6b6390b",
      root/"tests"/"test_saved_effect_key_write.py":"a59d01456619f4a309325920a6bc31a1ea9fbd4b33e04920ea59d1dd7d3d8996"}
for path,digest in pins.items():
    assert hashlib.sha256(path.read_bytes()).hexdigest()==digest
with pytest.MonkeyPatch.context() as mp:
    gen=tree.__wrapped__(mp); fixture=next(gen)
    try:
        with sandbox(fixture,mp) as (idx,q,orig,p,local):
            s=w.current_user_saved_keys(); ticket=s.preview(idx,q,enabled=True)
            actual=w._put
            def stop(ww,scope,parent,name,blob):
                if name=="verified.ok":raise OSError("fixture disk unavailable")
                return actual(ww,scope,parent,name,blob)
            mp.setattr(w,"_put",stop)
            outcome=apply(s,ticket)
            assert outcome.status=="needs_review" and p.read_bytes()!=orig
            old=p.read_bytes()
            v=fixture[0]; temp=v._path
            assert temp.parent==root.parent and re.fullmatch(r"pi07-[a-f0-9]{32}",temp.name)
            ident=v._w.identity(v._dirs["base"]);op=outcome.operation
            assert re.fullmatch(r"win:[0-9a-f]+:[0-9a-f]{32}",ident) and re.fullmatch("op-[0-9a-f]{32}",op)
            args=[str(base),"-I","-B","-S",str(reader),str(temp),ident,op]
            env={"SystemRoot":os.environ["SystemRoot"],"TEMP":str(temp),"TMP":str(temp)}
            assert set(env)=={"SystemRoot","TEMP","TMP"}
            print("CHILD_ARGS",repr(args),"CWD",str(root),"TIMEOUT",15,flush=True)
            result=subprocess.run(args,cwd=root,env=env,stdin=subprocess.DEVNULL,timeout=15,
                                  capture_output=True,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
            print("CHILD_EXIT",result.returncode, "STDOUT",result.stdout.strip(),"STDERR",result.stderr.strip())
            assert result.returncode==0 and result.stdout.strip()=="READONLY_RECOVERY_VERIFIED"
            assert p.read_bytes()==old and w.current_user_saved_keys().inspect_recovery()[0].phase=="needs_review"
    finally:
        try: next(gen)
        except StopIteration: pass
