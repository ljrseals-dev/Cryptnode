import unittest

from cryptnode_inference.hardware import detect_host


class HardwareInventoryTests(unittest.TestCase):
    def test_inventory_is_non_invasive_and_reports_platform(self):
        result = detect_host()
        self.assertTrue(result["system"])
        self.assertTrue(result["machine"])
        self.assertIn("available_commands", result)
        self.assertIn("vllm", result["available_commands"])
        self.assertIn("not proof", result["note"])


if __name__ == "__main__":
    unittest.main()
