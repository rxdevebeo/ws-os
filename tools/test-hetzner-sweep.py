#!/usr/bin/env python3
"""tools/hetzner-sweep.py без облака: вместо API — список ресурсов в памяти."""

import contextlib
import datetime
import importlib.util
import io
from pathlib import Path
import re
import unittest
from unittest import mock

TOOLS = Path(__file__).parent
spec = importlib.util.spec_from_file_location("sweep", TOOLS / "hetzner-sweep.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


def scenarios():
    paths = [*TOOLS.glob("hetzner-*.sh"), TOOLS / "cloud-smoke.sh"]
    return {path.name: path.read_text(encoding="utf-8") for path in paths}


class Cloud:
    """Диск и адрес не удаляются, пока их сервер существует."""

    def __init__(self):
        self.items, self.busy = {}, 0

    def add(self, kind, number, name, hours, stand=None, **more):
        created = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
        self.items[kind, number] = {
            "id": number, "name": name, "created": created.isoformat(),
            "labels": {"wsos": stand} if stand else {}, "protection": {"delete": False}, **more}

    def call(self, method, path):
        kind, _, rest = path[1:].partition("?")
        if method == "GET":
            page = int(re.search(r"\bpage=(\d+)", rest)[1])
            found = [dict(item) for (k, _), item in self.items.items() if k == kind]
            # По одному на страницу: проверяется и переход по страницам.
            return {kind: found[page - 1:page],
                    "meta": {"pagination": {"next_page": page + 1 if page < len(found) else None}}}
        kind, _, number = kind.partition("/")
        if self.busy and kind == "volumes":
            self.busy -= 1
            raise sweep.Failure("диск занят")
        del self.items[kind, int(number)]
        return {}


class Sweep(unittest.TestCase):
    def setUp(self):
        self.cloud = Cloud()
        for patch in (mock.patch.object(sweep, "call", self.cloud.call), mock.patch.object(sweep.time, "sleep")):
            patch.start()
            self.addCleanup(patch.stop)

    def run_tool(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return sweep.main(list(args)), out.getvalue()

    def left(self):
        return sorted(number for _, number in self.cloud.items)

    def test_removes_only_old_stands(self):
        self.cloud.add("servers", 1, "wsos-swap-gen", 9, "swap")
        self.cloud.add("servers", 2, "wsos-swap-wsos", 9, "swap")
        self.cloud.add("volumes", 3, "wsos-swap-data-1", 9, "swap")
        self.cloud.add("servers", 4, "wsos-bench-wsos", 1, "bench")
        self.cloud.add("servers", 5, "production", 900)
        self.cloud.add("servers", 6, "wsos-other", 900)
        self.cloud.add("servers", 7, "wsos-new", 900, "unknown")
        self.cloud.add("servers", 8, "mine", 900, "swap")
        code, _ = self.run_tool("delete")
        self.assertEqual((code, self.left()), (0, [4, 5, 6, 7, 8]))

    def test_list_removes_nothing(self):
        self.cloud.add("servers", 1, "wsos-swap-gen", 9, "swap")
        code, out = self.run_tool()
        self.assertEqual((code, self.left()), (0, [1]))
        self.assertIn("wsos-swap-gen", out)

    def test_young_resource_keeps_whole_stand(self):
        self.cloud.add("volumes", 1, "wsos-recovery-1", 9, "recovery")
        self.cloud.add("servers", 2, "wsos-recovery", 1, "recovery")
        self.run_tool("delete")
        self.assertEqual(self.left(), [1, 2])
        self.run_tool("delete", "--hours", "0.5")
        self.assertEqual(self.left(), [])

    def test_one_stand(self):
        self.cloud.add("servers", 1, "wsos-swap-gen", 9, "swap")
        self.cloud.add("servers", 2, "wsos-quota", 9, "quota")
        self.run_tool("delete", "--stand", "quota")
        self.assertEqual(self.left(), [1])

    def test_waits_for_busy_volume(self):
        self.cloud.add("servers", 1, "wsos-quota", 9, "quota")
        self.cloud.add("volumes", 2, "wsos-quota-1", 9, "quota")
        self.cloud.busy = 3
        code, _ = self.run_tool("delete")
        self.assertEqual((code, self.left()), (0, []))

    def test_reports_what_is_left(self):
        self.cloud.add("volumes", 2, "wsos-quota-1", 9, "quota")
        self.cloud.busy = 1000
        code, out = self.run_tool("delete")
        self.assertEqual((code, self.left()), (1, [2]))
        self.assertIn("остался диск wsos-quota-1", out)

    def test_protected_and_shared_stay(self):
        self.cloud.add("servers", 1, "wsos-private", 9, "private", protection={"delete": True})
        self.cloud.add("networks", 2, "wsos-private", 9, "private", servers=[1, 77])
        code, out = self.run_tool("delete")
        self.assertEqual((code, self.left()), (1, [1, 2]))
        self.assertIn("защита от удаления", out)
        self.assertIn("чужой сервер", out)

    def test_own_network_goes_after_servers(self):
        self.cloud.add("networks", 2, "wsos-private", 9, "private", servers=[1])
        self.cloud.add("servers", 1, "wsos-private", 9, "private")
        self.assertEqual((self.run_tool("delete")[0], self.left()), (0, []))

    def test_rejects_bad_hours(self):
        for hours in ("0", "-1", "nan", "inf"):
            with self.assertRaises(SystemExit):
                self.run_tool("delete", f"--hours={hours}")

    def test_stands_match_scenarios(self):
        found = set()
        for text in scenarios().values():
            found |= set(re.findall(r'"wsos":"([a-z]+)"', text.replace("\\", "")))
            found |= set(re.findall(r"^stand=([a-z]+)", text, re.M))
        self.assertEqual(found, sweep.STANDS)

    def test_every_scenario_sweeps_at_start(self):
        for name, text in scenarios().items():
            with self.subTest(name):
                self.assertTrue("tools/hetzner-sweep.py delete" in text or "source tools/hetzner-stand.sh" in text)


if __name__ == "__main__":
    unittest.main()
