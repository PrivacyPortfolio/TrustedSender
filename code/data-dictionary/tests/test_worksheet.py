"""worksheet.md is the dictionary's readable view of the tags and placeholders. An old one leads people into mistakes."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VALUES = "general-unsubscribe.values.csv"


class Worksheet(unittest.TestCase):
    def test_it_is_the_one_that_the_dictionary_gives_now(self):
        with tempfile.TemporaryDirectory() as d:
            values, out = os.path.join(d, VALUES), os.path.join(d, "worksheet.md")
            shutil.copy(os.path.join(HERE, VALUES), values)
            subprocess.run([sys.executable, "worksheet.py", "dictionary.source.json", "--values", values, "-o", out], cwd=HERE, check=True, capture_output=True)
            for made, kept in ((out, "worksheet.md"), (values, VALUES)):
                with open(made, "rb") as a, open(os.path.join(HERE, kept), "rb") as b:
                    self.assertEqual(a.read(), b.read(), f"{kept} is out of date: python worksheet.py dictionary.source.json --values {VALUES}")


if __name__ == "__main__":
    unittest.main()
