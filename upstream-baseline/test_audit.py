import unittest

from audit import AuditError, checked_submodules, declared_requirements


class SourceInventoryTests(unittest.TestCase):
    def test_requirements_read_without_execution(self):
        source = """
raise RuntimeError("must never execute")
class Recipe:
    def requirements(self):
        self.requires("wg/1.0")
        if True:
            self.requires("qt/2.0", options={"test": True})
"""
        self.assertEqual(declared_requirements(source), ["qt/2.0", "wg/1.0"])
        with self.assertRaises(AuditError):
            declared_requirements("self.requires(variable)")

    def test_pins_and_nested_checkout(self):
        expected = {"client/3rd/example": "a" * 40}
        good = " " + "a" * 40 + " client/3rd/example (v1)\n"
        nested = " " + "b" * 40 + " client/3rd/example/nested\n"
        self.assertEqual(checked_submodules(good + nested, expected), 2)
        for bad in ("", "+" + good[1:], "-" + good[1:], good.replace("a" * 40, "b" * 40),
                    good + " " + "b" * 40 + " unexpected\n", good + good):
            with self.subTest(bad=bad):
                with self.assertRaises(AuditError):
                    checked_submodules(bad, expected)


if __name__ == "__main__":
    unittest.main()
