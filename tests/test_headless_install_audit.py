"""Stdlib-only integration test, runnable with Python -I -S -B and no Qt installed."""
from argparse import Namespace
from contextlib import ExitStack, closing, contextmanager, redirect_stdout
import io
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from ae_plugin_installer import cli, core, install_audit as A, native_user_history as N
from ae_plugin_installer import native_user_import as T, user_history_store as H, win_targets as W


@unittest.skipUnless(os.name=="nt","requires disposable local NTFS fixture")
class HeadlessAudit(unittest.TestCase):
    def test_cli_record_duplicate_read_without_qt(self):
        class Control:
            cancelled=False
            def remaining(self):return 3.
            def check(self):pass
        isolated=bool(sys.flags.no_site)
        def no_qt():
            if isolated:
                self.assertFalse(any(k.startswith(("PySide","shiboken","ae_plugin_installer.ui_"))
                                     for k in sys.modules))
        no_qt()
        with tempfile.TemporaryDirectory(prefix="pi-h5-headless-") as tmp, ExitStack() as stack:
            box=Path(tmp);w=W._Windows();sid=w.principal()
            ancestor=N._open_path(w,box,stack,Control())
            home=box/"Home"
            h=w.relative(ancestor,"Home",kind="dir",create=True,access=W._DIR,share=3)
            w.close(h)
            @contextmanager
            def auth(_):yield N._Scope(sid,"fixture-logon",home)
            stack.enter_context(patch.object(N,"_authority",auth))
            stack.enter_context(patch.object(N,"_known",side_effect=AssertionError("real profile lookup")))
            stack.enter_context(patch.object(core,"is_admin",return_value=False))
            p=core.Plan(box/"Trial.zip",box,None,[core.Step(0,"",[
                core.Action("copy",box/"Example.aex",core.Dest("ae","Plug-ins"))])],[])
            roots=[box/"AdobeFixture"]
            target=roots[0]/"Plug-ins"/"Example.aex"
            r=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(target)),))
            req=uuid4()
            self.assertEqual(A.record_completed(p,r,roots,None,request_id=req).status,"recorded")
            self.assertEqual(A.record_completed(p,r,roots,None,request_id=req).status,"duplicate")
            history=T.current_user_history()
            rows=history.receipts(Control())
            self.assertEqual([(x.event["event_type"],x.package) for x in rows],[
                ("begin","Trial.zip"),("report","Trial.zip"),("finish","Trial.zip")])
            # Exercise the actual CLI and actual producer, stubbing only archive/install operations.
            stub_exec=stack.enter_context(patch.object(core,"execute_result",return_value=r))
            for obj,name,value in ((cli,"collect_archives",[p.archive]),(cli,"print_plan",None),
                (cli,"choose_ae",roots),(cli,"relaunch_as_admin",False),(core,"extract",None),
                (core,"extract_nested",None),(core,"ae_running",False),(core,"extractor_summary","fixture"),
                (core,"analyze",p)):
                stack.enter_context(patch.object(obj,name,return_value=value))
            args=Namespace(sandbox=None,paths=[p.archive],ae=None,yes=True,dry_run=False,
                           ofx=False,password=None,pause=False)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.run(args),0)
            self.assertEqual(stub_exec.call_count,1)
            self.assertEqual(len(history.receipts(Control())),6)
            db=home/H.APP_DIR/H.NAMES["receipts"]
            with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:
                self.assertEqual(c.execute("select final_status from runs").fetchall(),
                                 [("needs_review",),("needs_review",)])
                self.assertEqual(c.execute("select count(*) from owners").fetchone(),(0,))
            self.assertFalse(target.exists())
            no_qt()


if __name__=="__main__":
    unittest.main()
