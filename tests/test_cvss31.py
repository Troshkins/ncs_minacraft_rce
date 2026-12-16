import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import cvss31  # noqa: E402

# Expected values computed by hand from the formulas of the specification (section 7.1).
KNOWN = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,     # the well-known "9.8" vector
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:H": 7.1,
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0.0,
}


class CvssTest(unittest.TestCase):
    def test_known_vectors(self):
        for vector, expected in KNOWN.items():
            with self.subTest(vector=vector):
                self.assertEqual(cvss31.base_score(vector), expected)

    def test_severity_bands(self):
        self.assertEqual([cvss31.severity(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)],
                         ["None", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"])

    def test_roundup(self):
        self.assertEqual([cvss31.roundup(v) for v in (7.0116646, 8.094, 5.0, 9.76, 9.7600001, 8.0940001)], [7.1, 8.1, 5.0, 9.8, 9.8, 8.1])

    def test_invalid_vectors(self):
        for vector in ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
                       "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:N"):
            with self.subTest(vector=vector), self.assertRaises(ValueError):
                cvss31.parse(vector)

    def test_command_line(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = cvss31.main(["CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"])
        self.assertEqual(status, 0)
        self.assertEqual(output.getvalue().strip(), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H  7.5 (High)")


if __name__ == "__main__":
    unittest.main()
