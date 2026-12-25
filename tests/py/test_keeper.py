"""The keeper's kept save (python/rda/keeper.py): what the next open puts
back if IDA cannot read the save the worker made on its idle exit."""

import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

from load import module

keeper = module("keeper.py")


class KeepPrevious(unittest.TestCase):
    def test_kept_beside_it_as_rda_names_it(self):
        with tempfile.TemporaryDirectory() as d:
            idb = os.path.join(d, "hello.i64")
            pathlib.Path(idb).write_bytes(b"IDA2 the save it opened")
            prev = keeper.keep_previous(idb)
            self.assertEqual(prev, os.path.join(d, "hello.i64.prev"))
            # IDA writes the next save to a new file: the kept one stays
            os.remove(idb)
            pathlib.Path(idb).write_bytes(b"IDA2 a save it cannot read")
            self.assertEqual(pathlib.Path(prev).read_bytes(), b"IDA2 the save it opened")

    def test_an_older_one_is_replaced(self):
        with tempfile.TemporaryDirectory() as d:
            idb = os.path.join(d, "hello.i64")
            pathlib.Path(idb + ".prev").write_bytes(b"older")
            pathlib.Path(idb).write_bytes(b"newer")
            self.assertEqual(pathlib.Path(keeper.keep_previous(idb)).read_bytes(), b"newer")

    def test_a_part_of_it_is_not_kept(self):
        def full(src, dst):
            pathlib.Path(dst).write_bytes(b"new")
            raise OSError("No space left on device")

        with tempfile.TemporaryDirectory() as d, mock.patch.object(os, "link", side_effect=OSError):
            idb = os.path.join(d, "hello.i64")
            pathlib.Path(idb).write_bytes(b"newer")
            with mock.patch.object(keeper.shutil, "copy2", full):
                self.assertIsNone(keeper.keep_previous(idb))
            self.assertEqual(os.listdir(d), ["hello.i64"])

    def test_nothing_to_keep(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(keeper.keep_previous(os.path.join(d, "none.i64")))
            self.assertIsNone(keeper.keep_previous(None))


class Hook:
    def __init__(self):
        self.on = False

    def hook(self):
        self.on = True
        return True

    def unhook(self):
        self.on = False
        return True


class IdleExit(unittest.TestCase):
    """The idle exit with IDA's part played here: what ida-nexus is asked
    (`posts`), and a save each `/save_database`."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.idb = os.path.join(self.dir.name, "x.i64")
        pathlib.Path(self.idb).write_text("OLD")
        self.posts = []
        self.saves = 0
        state, changes = dict(keeper._state), dict(keeper._changes)
        self.addCleanup(keeper._state.update, state)
        self.addCleanup(keeper._changes.update, changes)
        self.addCleanup(self.dir.cleanup)
        for name, new in (("_post", self.post), ("keep_builds", lambda: None), ("_release", lambda: None)):
            p = mock.patch.object(keeper, name, new)
            p.start()
            self.addCleanup(p.stop)
        keeper._state.update(idb=self.idb, lease="k", last=1.0, busy=False, tried=None, again=0)
        keeper._changes.update(changed=True, saved=True)

    def post(self, path, body, _timeout):
        self.posts.append((path, body.get("save")))
        if path == "/save_database":
            self.saves += 1
            new = pathlib.Path(self.idb + ".new")
            new.write_text(f"save {self.saves}")
            new.replace(self.idb)
        return {"ok": True}

    def test_a_check_killed_from_outside_says_nothing_of_the_save(self):
        python = pathlib.Path(self.dir.name, "python")
        python.write_text("#!/bin/sh\necho 'Loading processor module' > \"$5\"\nkill -KILL $$\n")
        python.chmod(python.stat().st_mode | stat.S_IXUSR)
        cache = os.path.join(self.dir.name, "cache")
        package = mock.Mock(worker=mock.Mock(cache_dir=lambda: cache))
        with (
            mock.patch.object(keeper, "__package__", "rda_alone"),
            mock.patch.dict(sys.modules, {"rda_alone": package}),
            mock.patch.object(sys, "executable", str(python)),
        ):
            self.assertIsNone(keeper.check(self.idb))
            self.assertTrue(keeper._idle_exit())
        self.assertEqual(pathlib.Path(self.idb).read_text(), "save 1")
        self.assertEqual([p.name for p in pathlib.Path(self.dir.name).glob("*.damaged-*")], [])
        self.assertEqual(pathlib.Path(self.idb + ".prev").read_text(), "OLD")

    def test_a_change_made_after_the_save_is_saved_too(self):
        checks = []

        def check(_idb):
            checks.append(1)
            if len(checks) == 1:  # another client changes the database meanwhile
                keeper._changes.update(changed=True, saved=False)
            return 0, []

        with mock.patch.object(keeper, "check", check):
            self.assertFalse(keeper._idle_exit())
            self.assertEqual(self.posts, [("/save_database", None)])
            keeper._changes["saved"] = True  # as the next save's event does
            self.assertTrue(keeper._idle_exit())
        self.assertEqual(self.posts[1:], [("/save_database", None), ("/shutdown_database", False)])

    def test_one_that_goes_on_changing_is_saved_as_ida_exits(self):
        def check(_idb):
            keeper._changes.update(changed=True, saved=False)
            return 0, []

        with mock.patch.object(keeper, "check", check):
            self.assertEqual([keeper._idle_exit() for _ in range(4)], [False, False, False, True])
        self.assertNotIn(("/shutdown_database", False), self.posts)

    def test_changes_after_a_close_that_failed_count(self):
        keeper._changes.update(changed=False, saved=False, watch=Hook(), saves=Hook(), hooked=True, armed=True)
        keeper._state["thread"] = None
        keeper.stop(True, "token")
        self.assertFalse(keeper._changes["hooked"])
        thread = mock.Mock(is_alive=lambda: True)
        keeper._state.update(thread=thread, runtime=object())
        ida = mock.Mock(PATH_TYPE_IDB=0, get_path=lambda _t: self.idb)
        with mock.patch.dict(sys.modules, ida_loader=ida):
            keeper.touch({"port": 1, "token": "t"})
        self.assertTrue(keeper._changes["changed"])
        self.assertTrue(keeper._changes["hooked"])
        self.assertIsNone(keeper._state["close_saves"])
