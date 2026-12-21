#!/usr/bin/env python3
"""Проверка tools/web-compare.py без серверов: сорвавшийся генератор нагрузки и
отсутствие данных о процессоре не превращаются в числа.

    python3 tools/test-web-compare.py"""
import importlib.util
import io
import pathlib
import sys
import types
import unittest
from unittest import mock

AB = "Requests per second:    {} [#/sec] (mean)\n"
H2LOAD = "finished in 8.00s, 1000.50 req/s, 2.00MB/s\nrequests: 8004 total, 0 failed, 0 errored, 0 timeout\n"


def load_tool():
    path = pathlib.Path(__file__).with_name("web-compare.py")
    spec = importlib.util.spec_from_file_location("web_compare", path)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "argv", [str(path), "1", "1", "wsos", "nginx"]):
        spec.loader.exec_module(module)
    return module


wc = load_tool()


def ab(*results):
    """Подменяет процессы ab: (код завершения, вывод) каждого."""
    ps = [types.SimpleNamespace(returncode=code, communicate=lambda out=out: (out, None)) for code, out in results]
    return mock.patch.object(wc.subprocess, "Popen", side_effect=ps)


def h2load(code, out):
    return mock.patch.object(wc.subprocess, "run", return_value=types.SimpleNamespace(returncode=code, stdout=out))


class Load(unittest.TestCase):
    def test_ab_sums_both_processes(self):
        with ab((0, AB.format(100.5)), (0, AB.format(200.0) + "Non-2xx responses:      3\n")):
            self.assertEqual(wc.load("ab", [], "u", None)[:3], (300.5, 0.0, 3.0))

    def test_ab_failure_is_not_a_zero_rate(self):
        good = (0, AB.format(100))
        for results in ([(1, "ab: failed to start"), good], [good, (1, AB.format(5))], [good, (0, "нет итогов")]):
            with self.subTest(results), ab(*results):
                rps, _, _, out = wc.load("ab", [], "u", None)
                self.assertIsNone(rps)
                self.assertIn("ab: код", out)

    def test_h2load(self):
        with h2load(0, H2LOAD):
            self.assertEqual(wc.load("h2load", [], "u", None)[:3], (1000.5, 2 * 1.048576, 0.0))
        for code, out in ((1, H2LOAD), (0, "")):
            with self.subTest(code), h2load(code, out):
                self.assertIsNone(wc.load("h2load", [], "u", None)[0])


class Measure(unittest.TestCase):
    def measure(self, before, after, result=(100.0, 1.0, 0, "")):
        opened = lambda *_: io.StringIO("cpu 0 0 0 0 0 0 0 0\n")
        with mock.patch.object(wc, "server", side_effect=[before, after]), \
                mock.patch.object(wc, "load", return_value=result), \
                mock.patch.object(wc, "open", opened, create=True), \
                mock.patch.object(wc.time, "monotonic", side_effect=[0.0, 8.0]):
            return wc.measure("wsos", wc.SCEN[0])

    def test_cpu_is_the_counter_difference(self):
        before = {"bsp_busy_us": 500, "bsp_observed_us": 1000, "ap_user_us": 0}
        after = {"bsp_busy_us": 700, "bsp_observed_us": 3000, "ap_user_us": 0}
        self.assertEqual(self.measure(before, after)["cpu"], 10)

    def test_cpu_without_a_closed_window_is_unknown(self):
        same = {"bsp_busy_us": 500, "bsp_observed_us": 1000, "ap_user_us": 0}
        self.assertIsNone(self.measure(same, same)["cpu"])

    def test_failed_load_keeps_the_output(self):
        same = {"bsp_busy_us": 0, "bsp_observed_us": 0, "ap_user_us": 0}
        r = self.measure(same, same, (None, None, 0, "ab: код 1"))
        self.assertTrue(r["failed"])
        self.assertEqual(r["out"], "ab: код 1")
        self.assertNotIn("rps", r)


class Table(unittest.TestCase):
    ROW = {"scen": "s", "kind": "wsos", "mb": 0.0, "bad": 0, "client_idle": 50}
    FAILED = {"scen": "s", "kind": "wsos", "failed": True, "out": "x"}

    def test_failed_rows_are_not_in_the_median(self):
        rows = [{**self.ROW, "rps": 100, "cpu": 40}, self.FAILED, {**self.ROW, "rps": 300, "cpu": None}]
        self.assertEqual(wc.median(rows)["rps"], 200)
        self.assertEqual(wc.median(rows)["cpu"], 40)
        self.assertEqual(wc.cell("s", rows), "200 (100–300); сорвалось 1 из 3")

    def test_all_failed(self):
        good = [{**self.ROW, "rps": 100, "cpu": 40}]
        self.assertEqual(wc.table_row("s", [self.FAILED], good),
                         "| s | —; сорвалось 1 из 1 | 100 (100–100) | — | — | 40% | — / 50% |")


if __name__ == "__main__":
    unittest.main()
