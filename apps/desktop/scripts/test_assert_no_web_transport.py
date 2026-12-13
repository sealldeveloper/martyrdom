"""Pure parser tests; CI runs the real Cargo tree in a separate step."""

import unittest

from assert_no_web_transport import forbidden_packages


class DependencyGuardTests(unittest.TestCase):
    def test_rejects_http_adapter_and_webview_transitively(self):
        tree = "martyrdom-desktop v0.1.0\npostmortem-api v0.1.0\naxum v0.8.4\ntower-http v0.6.6 (*)\nwry v0.53.0\n"
        self.assertEqual(forbidden_packages(tree), {"axum", "tower-http", "wry"})

    def test_normal_native_dependencies_are_allowed(self):
        tree = "martyrdom-desktop v0.1.0\neframe v0.38.0\npostmortem-api v0.1.0\n"
        self.assertEqual(forbidden_packages(tree), set())

    def test_prefixes_and_unformatted_lines_do_not_prove_presence(self):
        tree = "axum-not-linked v1.0\nexample declares axum v0.8.0\naxum (malformed)\n"
        self.assertEqual(forbidden_packages(tree), set())


if __name__ == "__main__":
    unittest.main()
