import unittest
from unittest.mock import MagicMock, patch
import wp_plugin_audit

class TestWPPluginAudit(unittest.TestCase):
    def setUp(self):
        self.checker = wp_plugin_audit.VulnerabilityChecker(api_token="TEST_TOKEN", mock=True)

    def test_version_compare(self):
        # v1 < v2 -> -1
        self.assertEqual(self.checker.version_compare("1.0.0", "1.0.1"), -1)
        # v1 > v2 -> 1
        self.assertEqual(self.checker.version_compare("2.0", "1.9.9"), 1)
        # equal
        self.assertEqual(self.checker.version_compare("1.5", "1.5"), 0)

    def test_is_vulnerable_true(self):
        vuln = {"fixed_in": "2.0.0"}
        # Installed 1.5 < Fixed 2.0.0 => Vulnerable
        self.assertTrue(self.checker.is_vulnerable("1.5.0", vuln))

    def test_is_vulnerable_false(self):
        vuln = {"fixed_in": "2.0.0"}
        # Installed 2.1 > Fixed 2.0.0 => Not Vulnerable
        self.assertFalse(self.checker.is_vulnerable("2.1.0", vuln))
    
    def test_is_vulnerable_exact_match(self):
        vuln = {"fixed_in": "2.0.0"}
        # Usually fixed_in means "fixed in this version", so installing this version is safe
        self.assertFalse(self.checker.is_vulnerable("2.0.0", vuln))

if __name__ == '__main__':
    unittest.main()
