"""Tests du calcul OWASP Benchmark (python3 -m unittest discover -s scripts/benchmark)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import owasp_benchmark as ob  # noqa: E402


def expected(tp=272, tn=232, cat="sqli", cwe=89):
    rows = [(f"T{i:05}", cat, True, cwe) for i in range(tp)]
    rows += [(f"N{i:05}", cat, False, cwe) for i in range(tn)]
    return rows


def flagged(names, cwe=89):
    return {n: {cwe} for n in names}, {n: {"taint-sql-injection"} for n in names}


class Regressions(unittest.TestCase):
    def setUp(self):
        self.rows = expected()
        positives = [n for n, _, real, _ in self.rows if real]
        self.ref = ob.score(self.rows, *flagged(positives))
        self.positives = positives

    def test_one_missed_case_fails_despite_rounded_score(self):
        # Revue externe, constat 05 : 271/272 donnait 99,6 et passait avec 0,5 de marge.
        now = ob.score(self.rows, *flagged(self.positives[1:]))
        self.assertEqual(now["categories"]["sqli"]["score"], 99.6)
        self.assertTrue(ob.regressions(now, self.ref))

    def test_first_false_positive_fails(self):
        rows = expected(tp=0, tn=275, cat="weakrand", cwe=330)
        ref = ob.score(rows, {}, {})
        now = ob.score(rows, *flagged(["N00000"], cwe=330))
        self.assertTrue(ob.regressions(now, ref))

    def test_swap_at_equal_count_fails(self):
        ref = ob.score(self.rows, *flagged(self.positives[1:]))
        now = ob.score(self.rows, *flagged(self.positives[:-1]))
        self.assertEqual(ref["categories"]["sqli"]["score"], now["categories"]["sqli"]["score"])
        self.assertTrue(ob.regressions(now, ref))

    def test_old_baseline_compares_raw_counts(self):
        ref = {"categories": {"sqli": {"fn": 0, "fp": 0, "score": 100.0}}}
        now = ob.score(self.rows, *flagged(self.positives[1:]))
        self.assertTrue(ob.regressions(now, ref))
        same = ob.score(self.rows, *flagged(self.positives))
        self.assertFalse(ob.regressions(same, ref))


class Inputs(unittest.TestCase):
    def test_missing_baseline_is_an_error(self):
        with self.assertRaises(ob.MeasureError):
            ob.load_baseline(Path("/inexistant/ref.json"))

    def test_baseline_without_categories_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "ref.json"
            p.write_text("{}", encoding="utf-8")
            with self.assertRaises(ob.MeasureError):
                ob.load_baseline(p)

    def test_same_stem_in_two_folders_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"
            p.write_text(json.dumps({"files": [
                {"path": "a/Cas.py", "issues": []},
                {"path": "b/Cas.py", "issues": []},
            ]}), encoding="utf-8")
            with self.assertRaises(ob.MeasureError):
                ob.load_findings(p)

    def test_missing_case_file_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "T00000.py").write_text("", encoding="utf-8")
            with self.assertRaises(ob.MeasureError):
                ob.check_cases([("T00000", "x", True, 1), ("T00001", "x", True, 1)], Path(d))
            ob.check_cases([("T00000", "x", True, 1)], Path(d))

    def test_undiscriminating_category_is_flagged(self):
        rows = [("A", "codeinj", True, 94), ("B", "codeinj", False, 94)]
        result = ob.score(rows, *flagged(["A", "B"], cwe=94))
        self.assertEqual(ob.undiscriminating(result), ["codeinj"])
        self.assertIn("sans discrimination", ob.markdown(result, None))


if __name__ == "__main__":
    unittest.main()
