import os
import tempfile
import unittest

from evolution.kernel import EvolutionKernel, SeedBlocked

GATES = ("spec_compliance", "naming", "engineering", "semantic_alignment", "review_record")


def make_seed(sid="SEED-TEST", truth="测试真值"):
    return {
        "seed_id": sid,
        "source": "test",
        "truth": truth,
        "review": {g: True for g in GATES},
    }


class TestEvolution(unittest.TestCase):
    def test_feed_and_chain(self):
        with tempfile.TemporaryDirectory() as d:
            k = EvolutionKernel(state_dir=d)
            r = k.feed(make_seed())
            self.assertTrue(r["fed"])
            self.assertEqual(r["seq"], 1)
            dup = k.feed(make_seed())
            self.assertFalse(dup["fed"])
            self.assertTrue(k.ledger.verify())

    def test_missing_gate_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            k = EvolutionKernel(state_dir=d)
            s = make_seed()
            s["review"]["naming"] = False
            with self.assertRaises(SeedBlocked):
                k.feed(s)

    def test_sanitize_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            k = EvolutionKernel(state_dir=d)
            with self.assertRaises(SeedBlocked):
                k.feed(make_seed(truth="run rm -rf / now"))
            with self.assertRaises(SeedBlocked):
                k.feed(make_seed(truth="contact 13812345678"))


if __name__ == "__main__":
    unittest.main()
