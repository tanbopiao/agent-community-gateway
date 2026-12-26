#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""裁决册同步器单测（2026-12-03）：合并去重、只增不覆盖、注记补齐、无变化不写。"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "kernel"))

import adjudication_sync as sync  # noqa: E402


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)


class MergeRulingsTest(unittest.TestCase):
    def test_merge_adds_new_ruling(self):
        main = [{"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                 "ruled_at": "2026-12-01", "source": "项目决策"}]
        archive = []
        added = sync.merge_rulings(main, archive)
        self.assertEqual(len(added), 1)
        self.assertEqual(len(archive), 1)
        self.assertEqual(archive[0]["ruling"], "深拆归档")

    def test_merge_dedup_by_fingerprint_and_date(self):
        item = {"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                "ruled_at": "2026-12-01"}
        archive = [dict(item)]
        added = sync.merge_rulings([dict(item)], archive)
        self.assertEqual(added, [])
        self.assertEqual(len(archive), 1)

    def test_merge_same_fingerprint_new_date_is_new_entry(self):
        item = {"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                "ruled_at": "2026-12-01"}
        reopen = {"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "重开观察",
                  "ruled_at": "2026-12-02"}
        archive = [dict(item)]
        added = sync.merge_rulings([reopen], archive)
        self.assertEqual(len(added), 1)
        self.assertEqual(len(archive), 2)

    def test_merge_never_overwrites_archive_entry(self):
        old = {"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
               "ruled_at": "2026-12-01", "source": "旧正源"}
        new = {"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "改判",
               "ruled_at": "2026-12-01", "source": "新正源"}
        archive = [dict(old)]
        sync.merge_rulings([new], archive)
        self.assertEqual(archive[0]["source"], "旧正源")
        self.assertEqual(len(archive), 1)

    def test_merge_skips_non_dict(self):
        added = sync.merge_rulings(["junk", 42, None], [])
        self.assertEqual(added, [])


class BackfillNotesTest(unittest.TestCase):
    def test_note_by_fingerprint_hit(self):
        rulings = [{"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                    "ruled_at": "2026-12-01"}]
        pending = [{"ts": "t1", "repo": "a", "fingerprint": "a||9aa6c2c3",
                    "status": "pending"}]
        n = sync.backfill_notes(pending, rulings)
        self.assertEqual(n, 1)
        self.assertIn("已裁", pending[0]["note"])

    def test_note_by_repo_level_ruling(self):
        rulings = [{"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                    "ruled_at": "2026-12-01"}]
        pending = [{"ts": "t1", "repo": "a", "fingerprint": "a|持续观察",
                    "status": "pending"}]
        n = sync.backfill_notes(pending, rulings)
        self.assertEqual(n, 1)

    def test_no_note_for_unruled_repo(self):
        rulings = [{"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                    "ruled_at": "2026-12-01"}]
        pending = [{"ts": "t1", "repo": "b", "fingerprint": "b|持续观察",
                    "status": "pending"}]
        n = sync.backfill_notes(pending, rulings)
        self.assertEqual(n, 0)
        self.assertNotIn("note", pending[0])

    def test_reopen_ruling_does_not_backfill(self):
        rulings = [{"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "重开观察",
                    "ruled_at": "2026-12-02"}]
        pending = [{"ts": "t1", "repo": "a", "fingerprint": "a|持续观察",
                    "status": "pending"}]
        n = sync.backfill_notes(pending, rulings)
        self.assertEqual(n, 0)

    def test_existing_note_skipped(self):
        rulings = [{"fingerprint": "a||9aa6c2c3", "repo": "a", "ruling": "深拆归档",
                    "ruled_at": "2026-12-01"}]
        pending = [{"ts": "t1", "repo": "a", "fingerprint": "a||9aa6c2c3",
                    "status": "pending", "note": "2026-12-02 归档注记：人工"}]
        n = sync.backfill_notes(pending, rulings)
        self.assertEqual(n, 0)
        self.assertEqual(pending[0]["note"], "2026-12-02 归档注记：人工")

    def test_latest_ruling_wins_per_repo(self):
        rulings = [
            {"fingerprint": "a||x", "repo": "a", "ruling": "深拆归档",
             "ruled_at": "2026-12-01"},
            {"fingerprint": "a||y", "repo": "a", "ruling": "重开观察",
             "ruled_at": "2026-12-02"},
        ]
        pending = [{"ts": "t1", "repo": "a", "fingerprint": "a|持续观察",
                    "status": "pending"}]
        n = sync.backfill_notes(pending, rulings)
        self.assertEqual(n, 0)


class EndToEndTest(unittest.TestCase):
    def test_no_change_no_rewrite(self):
        with tempfile.TemporaryDirectory() as d:
            main_p = os.path.join(d, "main.json")
            arch_p = os.path.join(d, "archive.json")
            pend_p = os.path.join(d, "pending.json")
            ruling = {"fingerprint": "a||9aa6c2c3", "repo": "a",
                      "ruling": "深拆归档", "ruled_at": "2026-12-01"}
            write_json(main_p, [ruling])
            write_json(arch_p, [])
            write_json(pend_p, [{"ts": "t1", "repo": "a",
                                 "fingerprint": "a||9aa6c2c3",
                                 "status": "pending"}])
            script = os.path.abspath(sync.__file__)
            rc = os.system(f'{sys.executable} "{script}" --main-path "{main_p}" '
                           f'--archive-path "{arch_p}" --pending-path "{pend_p}"')
            self.assertEqual(rc, 0)
            with open(arch_p, encoding="utf-8") as f:
                self.assertEqual(len(json.load(f)), 1)
            with open(pend_p, encoding="utf-8") as f:
                self.assertIn("note", json.load(f)[0])
            # 第二次跑：无新增无补注记，文件内容不变
            before_a = open(arch_p, encoding="utf-8").read()
            before_p = open(pend_p, encoding="utf-8").read()
            rc = os.system(f'{sys.executable} "{script}" --main-path "{main_p}" '
                           f'--archive-path "{arch_p}" --pending-path "{pend_p}"')
            self.assertEqual(rc, 0)
            self.assertEqual(open(arch_p, encoding="utf-8").read(), before_a)
            self.assertEqual(open(pend_p, encoding="utf-8").read(), before_p)

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            main_p = os.path.join(d, "main.json")
            arch_p = os.path.join(d, "archive.json")
            ruling = {"fingerprint": "a||9aa6c2c3", "repo": "a",
                      "ruling": "深拆归档", "ruled_at": "2026-12-01"}
            write_json(main_p, [ruling])
            write_json(arch_p, [])
            script = os.path.abspath(sync.__file__)
            rc = os.system(f'{sys.executable} "{script}" --main-path "{main_p}" '
                           f'--archive-path "{arch_p}" --dry-run')
            self.assertEqual(rc, 0)
            with open(arch_p, encoding="utf-8") as f:
                self.assertEqual(json.load(f), [])


if __name__ == "__main__":
    unittest.main()
