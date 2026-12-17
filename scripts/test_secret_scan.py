"""Unit tests for the secret scanner."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secret_scan import scan_paths


class SecretScanTests(unittest.TestCase):
    def test_clean_env_example_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_ex = root / ".env.example"
            env_ex.write_text("JWT_SECRET_KEY=CHANGE_ME_TO_A_LONG_RANDOM_LOCAL_SECRET\n", encoding="utf-8")
            self.assertEqual(scan_paths(root, [env_ex]), [])

    def test_real_env_file_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            env_file.write_text("JWT_SECRET_KEY=anything\n", encoding="utf-8")
            findings = scan_paths(root, [env_file])
            self.assertTrue(any("FORBIDDEN_FILE" in f for f in findings))

    def test_private_key_and_hardcoded_secret_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "config.py"
            bad.write_text(
                '-----BEGIN PRIVATE KEY-----\njwt_secret_key = "super_real_leaked_secret_value"\n',
                encoding="utf-8",
            )
            findings = scan_paths(root, [bad])
            self.assertEqual(len(findings), 2)


if __name__ == "__main__":
    unittest.main()
