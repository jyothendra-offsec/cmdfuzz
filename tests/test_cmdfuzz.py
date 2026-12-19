"""Test suite for cmdfuzz. Run: python -m unittest discover -s tests"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cmdfuzz import sources, transforms  # noqa: E402
from cmdfuzz.engine import Plan, run  # noqa: E402
from cmdfuzz.filters import Filter, _num_pred  # noqa: E402


def make_plan(template, srcs, **kw):
    chains = {s.name: transforms.resolve_chain(s.transforms, transforms.BUILTIN)
              for s in srcs}
    return Plan(template=template, sources=srcs, chains=chains, **kw)


class TestSources(unittest.TestCase):
    def test_list(self):
        s = sources.parse_list("x=a,b,c")
        self.assertEqual(s.name, "x")
        self.assertEqual(s.values, ["a", "b", "c"])

    def test_list_with_transforms(self):
        s = sources.parse_list("x=a,b::upper,reverse")
        self.assertEqual(s.transforms, ["upper", "reverse"])
        self.assertEqual(s.values, ["a", "b"])

    def test_range_basic(self):
        self.assertEqual(sources.parse_range("n=1-5").values,
                         ["1", "2", "3", "4", "5"])

    def test_range_step(self):
        self.assertEqual(sources.parse_range("n=0-10/5").values, ["0", "5", "10"])

    def test_brute(self):
        s = sources.parse_brute("p=ab:2")
        self.assertEqual(s.values, ["aa", "ab", "ba", "bb"])

    def test_brute_with_transforms(self):
        s = sources.parse_brute("p=ab:2::upper")
        self.assertEqual(s.transforms, ["upper"])

    def test_wordlist(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("one\ntwo\nthree\n")
            path = f.name
        try:
            self.assertEqual(sources.parse_wordlist(f"w={path}").values,
                             ["one", "two", "three"])
        finally:
            os.unlink(path)

    def test_bad_name(self):
        with self.assertRaises(sources.SourceError):
            sources.parse_list("1bad=a,b")

    def test_range_bad_bounds(self):
        with self.assertRaises(sources.SourceError):
            sources.parse_range("n=a-z")


class TestTransforms(unittest.TestCase):
    def test_builtins(self):
        self.assertEqual(transforms.BUILTIN["urlencode"]("a b"), "a%20b")
        self.assertEqual(transforms.BUILTIN["b64"]("abc"), "YWJj")
        self.assertEqual(transforms.BUILTIN["reverse"]("abc"), "cba")

    def test_chain(self):
        chain = transforms.resolve_chain(["upper", "reverse"], transforms.BUILTIN)
        self.assertEqual(chain("abc"), "CBA")

    def test_unknown(self):
        with self.assertRaises(transforms.TransformError):
            transforms.resolve_chain(["nope"], transforms.BUILTIN)

    def test_plugin(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write("TRANSFORMS = {'excl': lambda s: s + '!'}\n")
            path = f.name
        try:
            reg = transforms.build_registry(path)
            self.assertEqual(reg["excl"]("hi"), "hi!")
            self.assertIn("urlencode", reg)  # builtins still present
        finally:
            os.unlink(path)


class TestEngineRender(unittest.TestCase):
    def test_substitute_and_quote(self):
        p = make_plan("echo {{x}}", [sources.parse_list("x=a b")])
        self.assertEqual(p.render({"x": "a b"}), "echo 'a b'")

    def test_raw_no_quote(self):
        p = make_plan("echo {{x}}", [sources.parse_list("x=a b")], raw=True)
        self.assertEqual(p.render({"x": "a b"}), "echo a b")

    def test_transform_applied_in_render(self):
        p = make_plan("echo {{x}}", [sources.parse_list("x=a b::urlencode")], raw=True)
        self.assertEqual(p.render({"x": "a b"}), "echo a%20b")

    def test_repeated_marker(self):
        p = make_plan("{{x}}-{{x}}", [sources.parse_list("x=z")], raw=True)
        self.assertEqual(p.render({"x": "z"}), "z-z")

    def test_total_product(self):
        p = make_plan("{{a}}{{b}}",
                      [sources.parse_list("a=1,2,3"), sources.parse_list("b=x,y")])
        self.assertEqual(p.total(), 6)

    def test_total_zip(self):
        p = make_plan("{{a}}{{b}}",
                      [sources.parse_list("a=1,2"), sources.parse_list("b=x,y")],
                      mode="zip")
        self.assertEqual(p.total(), 2)

    def test_zip_length_mismatch(self):
        p = make_plan("{{a}}{{b}}",
                      [sources.parse_list("a=1,2,3"), sources.parse_list("b=x,y")],
                      mode="zip")
        with self.assertRaises(sources.SourceError):
            p.validate()

    def test_missing_marker(self):
        p = make_plan("echo nope", [sources.parse_list("a=1")])
        with self.assertRaises(sources.SourceError):
            p.validate()


class TestFilters(unittest.TestCase):
    def test_num_pred(self):
        self.assertTrue(_num_pred(">5")(6))
        self.assertFalse(_num_pred(">5")(5))
        self.assertTrue(_num_pred("10-20")(15))
        self.assertTrue(_num_pred("1,2,3")(2))
        self.assertTrue(_num_pred(">=5")(5))

    def _res(self, code=0, out="", dur=0.0):
        from cmdfuzz.engine import Result
        r = Result(combo={"x": "1"}, command="c", code=code)
        r.out_len = len(out); r._full_out = out; r.duration = dur
        return r

    def test_match_code(self):
        f = Filter(mc="0")
        self.assertTrue(f.show(self._res(code=0)))
        self.assertFalse(f.show(self._res(code=1)))

    def test_hide_precedence(self):
        f = Filter(mc="0", fc="0")  # hide wins
        self.assertFalse(f.show(self._res(code=0)))

    def test_match_regex_multiline(self):
        f = Filter(mr="^200$")
        self.assertTrue(f.show(self._res(out="200\n")))
        self.assertFalse(f.show(self._res(out="404\n")))

    def test_size_and_time(self):
        self.assertTrue(Filter(ms=">3").show(self._res(out="abcd")))
        self.assertTrue(Filter(mt=">0.5").show(self._res(dur=1.0)))


class TestEndToEnd(unittest.TestCase):
    def test_run_echo(self):
        p = make_plan("echo val={{n}}", [sources.parse_range("n=1-5")])
        results = list(run(p, threads=4))
        self.assertEqual(len(results), 5)
        self.assertTrue(all(r.code == 0 for r in results))
        got = sorted(r._full_out.strip() for r in results)
        self.assertEqual(got, [f"val={i}" for i in range(1, 6)])

    def test_run_limit(self):
        p = make_plan("echo {{n}}", [sources.parse_range("n=1-100")])
        self.assertEqual(len(list(run(p, threads=4, limit=3))), 3)

    def test_run_skip_keys(self):
        p = make_plan("echo {{n}}", [sources.parse_range("n=1-3")])
        skip = {"n=1", "n=2"}
        results = list(run(p, threads=2, skip_keys=skip))
        self.assertEqual([r.combo["n"] for r in results], ["3"])

    def test_nonzero_exit(self):
        p = make_plan("test {{n}} -lt 2", [sources.parse_list("n=1,5")])
        by = {r.combo["n"]: r.code for r in run(p, threads=2)}
        self.assertEqual(by["1"], 0)
        self.assertNotEqual(by["5"], 0)

    def test_timeout(self):
        p = make_plan("sleep {{n}}", [sources.parse_list("n=3")], timeout=0.3)
        r = list(run(p, threads=1))[0]
        self.assertTrue(r.timed_out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
