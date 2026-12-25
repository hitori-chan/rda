"""The record of what an IDA process is doing (python/rda/worker.py), as
src/worker.rs reads it: two halves of JSON padded to HALF bytes."""

import json
import os
import tempfile
import threading
import unittest

from load import module

worker = module("worker.py")


def halves(path):
    b = open(path, "rb").read()
    return [json.loads(b[i * worker.HALF : (i + 1) * worker.HALF].decode().strip(" \x00") or "null") for i in (0, 1)]


class Record(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "workers", f"{os.getpid()}.json")
        worker._call.clear()

    def tearDown(self):
        self.dir.cleanup()

    def test_a_call_what_it_does_and_its_end(self):
        req = {"cmd": "dec", "record": self.path, "op": "rda-op-1", "origin": {"pid": 12, "argv": "rda dec f"}}
        worker.begin(req)
        main, watch = halves(self.path)
        self.assertEqual(os.path.getsize(self.path), 2 * worker.HALF)
        self.assertEqual(
            (main["pid"], main["cmd"], main["argv"], main["client"], main["op"]),
            (os.getpid(), "dec", "rda dec f", 12, "rda-op-1"),
        )
        self.assertIsNone(watch)
        worker.doing("decompiling f (1000)")
        self.assertEqual(halves(self.path)[0]["doing"], "decompiling f (1000)")
        worker.doing(None)
        self.assertNotIn("doing", halves(self.path)[0])
        worker.end()
        main = halves(self.path)[0]
        self.assertNotIn("since", main)
        self.assertEqual(main["last"], {"cmd": "dec", "argv": "rda dec f", "client": 12})
        self.assertIn("ended", main)

    def test_a_background_build_says_so(self):
        worker.begin(
            {"cmd": "find_c", "record": self.path, "origin": {"pid": 13, "argv": "rda find c x", "background": True}}
        )
        main = halves(self.path)[0]
        self.assertEqual((main["argv"], main["background"]), ("rda find c x", True))
        worker.end()
        self.assertEqual(halves(self.path)[0]["last"]["background"], True)
        worker.begin({"cmd": "dec", "record": self.path, "origin": {"pid": 12, "argv": "rda dec f"}})
        self.assertNotIn("background", halves(self.path)[0])

    def test_the_keepers_half_is_its_own(self):
        worker.begin({"cmd": "py", "record": self.path})
        stalled = worker.sample(True, 8.0)
        self.assertLess(stalled, 1)
        main, watch = halves(self.path)
        self.assertEqual(main["cmd"], "py")
        self.assertEqual((watch["owed"], watch["stall"]), (True, 8.0))
        self.assertIsInstance(watch["cpu"], int)
        worker.doing("decompiling g (2000)")  # the main thread's half leaves the keeper's alone
        self.assertEqual(halves(self.path)[1]["owed"], True)

    def test_a_long_name_keeps_the_record_whole(self):
        worker.begin({"cmd": "dec", "record": self.path, "origin": {"argv": "rda dec x"}})
        worker.doing("decompiling " + "A" * 5000)
        main = halves(self.path)[0]
        self.assertEqual(main["cmd"], "dec")
        self.assertNotIn("doing", main)

    def test_a_long_command_line_in_any_script_keeps_the_record_whole(self):
        argv = "rda cmt set F '" + "đọc cấu hình từ thanh ghi của bộ điều khiển " * 9 + "'"
        worker.begin({"cmd": "cmt_set", "record": self.path, "origin": {"pid": 1, "argv": argv}})
        self.assertEqual(halves(self.path)[0]["cmd"], "cmt_set")
        worker.end()
        self.assertEqual(os.path.getsize(self.path), 2 * worker.HALF)
        self.assertIn("ended", halves(self.path)[0])

    def test_no_record_asked_none_written(self):
        worker.begin({"cmd": "dec"})
        worker.doing("x")
        worker.end()
        self.assertFalse(os.path.exists(self.path))


class Stacks(unittest.TestCase):
    def test_the_main_thread_first_and_alike_threads_once(self):
        ev = threading.Event()
        ts = [threading.Thread(target=ev.wait, name=f"waiter-{i}") for i in range(5)]
        for t in ts:
            t.start()
        try:
            text = worker.stacks()
        finally:
            ev.set()
            for t in ts:
                t.join()
        self.assertTrue(text.startswith("Thread MainThread (main):"), text[:200])
        self.assertIn("5 threads: waiter-", text)
