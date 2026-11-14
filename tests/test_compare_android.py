import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "skills/mobile-security-review/scripts/compare_android.py"


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def manifest(self, name, app="", children="", permissions="", package="org.example.app"):
        return self.write(name, '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="' + package + '">' + permissions + '<application ' + app + '>' + children + '</application></manifest>')

    def run_comparison(self, before, after, *extra):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--before-manifest", before,
             "--after-manifest", after, *extra],
            capture_output=True, text=True, check=False,
        )
        return result.returncode, json.loads(result.stdout)

    def test_security_changes_keep_before_and_after(self):
        before = self.manifest("before.xml", 'android:debuggable="false"',
                               '<activity android:name=".Entry" android:exported="false"/>')
        after = self.manifest("after.xml", 'android:debuggable="true"',
                              '<activity android:name=".Entry" android:exported="true"/>',
                              '<uses-permission android:name="android.permission.CAMERA"/>')
        code, report = self.run_comparison(before, after)
        self.assertEqual(code, 1)
        changes = {item["category"]: item for item in report["changes"]}
        self.assertEqual(changes["components"]["before"]["exported"], "false")
        self.assertEqual(changes["components"]["after"]["exported"], "true")
        self.assertEqual(changes["application"]["key"], "debuggable")
        self.assertEqual(changes["permissions"]["before"], [])

    def test_component_order_formatting_and_equivalent_names_are_ignored(self):
        before = self.manifest("before.xml", children='<service android:name=".Worker"/><activity android:name=".Entry"/>')
        after = self.manifest("after.xml", children='\n<activity android:name="org.example.app.Entry"/>\n<service android:name="Worker"/>')
        code, report = self.run_comparison(before, after)
        self.assertEqual(code, 0)
        self.assertEqual(report["changes"], [])

    def test_removal_and_omitted_attribute_are_explicit(self):
        before = self.manifest("before.xml", 'android:allowBackup="false"',
                               '<receiver android:name=".Listener" android:exported="true"/>')
        after = self.manifest("after.xml")
        code, report = self.run_comparison(before, after)
        self.assertEqual(code, 1)
        self.assertTrue(all(item["after"] is None for item in report["changes"]))

    def test_network_change_and_debug_section_are_preserved(self):
        before = self.manifest("before.xml", 'android:networkSecurityConfig="@xml/network"')
        after = self.manifest("after.xml", 'android:networkSecurityConfig="@xml/network"')
        old = self.write("old-network.xml", '<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>')
        new = self.write("new-network.xml", '<network-security-config><base-config cleartextTrafficPermitted="true"/><debug-overrides/></network-security-config>')
        code, report = self.run_comparison(before, after, "--before-network-config", old, "--after-network-config", new)
        self.assertEqual(code, 1)
        self.assertEqual([change["category"] for change in report["changes"]], ["network"])

    def test_incomplete_input_suppresses_misleading_comparison(self):
        good = self.manifest("good.xml")
        bad_inputs = [
            self.write("broken.xml", "<manifest"),
            self.manifest("unresolved.xml", 'android:debuggable="@bool/debug"'),
            self.manifest("resource.xml", 'android:networkSecurityConfig="@xml/network"'),
            self.manifest("different.xml", package="org.example.other"),
            self.manifest("duplicate.xml", children='<activity android:name=".A"/><activity android:name="A"/>'),
            self.write("entity.xml", '<!DOCTYPE manifest [<!ENTITY a "b">]><manifest/>'),
            self.root / "missing.xml",
        ]
        for path in bad_inputs:
            with self.subTest(path=path):
                code, report = self.run_comparison(good, path)
                self.assertEqual(code, 2)
                self.assertEqual(report["completion"], "incomplete")
                self.assertEqual(report["changes"], [])


if __name__ == "__main__":
    unittest.main()
