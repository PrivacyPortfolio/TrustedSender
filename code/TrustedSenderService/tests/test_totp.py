import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import totp

SECRET = b"12345678901234567890"  # the RFC 4226 / 6238 test secret


class TotpTests(unittest.TestCase):
    def test_rfc4226_vectors(self):
        expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
        self.assertEqual([totp.hotp(SECRET, n) for n in range(10)], expected)

    def test_rfc6238_vector(self):
        self.assertEqual(totp.hotp(SECRET, totp.step_at(59), digits=8), "94287082")

    def test_window_and_replay(self):
        now = 1_000_000.0
        step = totp.step_at(now)
        for offset in (-1, 0, 1):
            self.assertEqual(totp.verify(SECRET, totp.hotp(SECRET, step + offset), now), step + offset)
        self.assertIsNone(totp.verify(SECRET, totp.hotp(SECRET, step + 2), now))   # too far ahead
        self.assertIsNone(totp.verify(SECRET, totp.hotp(SECRET, step - 2), now))   # too old
        code = totp.hotp(SECRET, step)
        self.assertIsNone(totp.verify(SECRET, code, now, last_step=step))           # a code works once
        self.assertIsNone(totp.verify(SECRET, totp.hotp(SECRET, step - 1), now, last_step=step))

    def test_bad_shapes(self):
        for bad in ("", "12345", "1234567", "abcdef", "12 34 5x"):
            self.assertIsNone(totp.verify(SECRET, bad, 1_000_000.0))
        code = totp.hotp(SECRET, totp.step_at(1_000_000.0))
        self.assertIsNotNone(totp.verify(SECRET, code[:3] + " " + code[3:], 1_000_000.0))  # spaces are fine

    def test_uri(self):
        uri = totp.otpauth_uri(SECRET, "a@b.example", "TrustedSender")
        self.assertTrue(uri.startswith("otpauth://totp/TrustedSender%3Aa%40b.example?"))
        self.assertIn("secret=" + totp.to_base32(SECRET), uri)


if __name__ == "__main__":
    unittest.main()
