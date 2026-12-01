"""Check that the reviewer archive contains only its declared packets."""

import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from package_v2_review import MEMBERS, package


class PackageV2ReviewTests(unittest.TestCase):
    def test_only_cover_and_two_packets_are_included(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in MEMBERS:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"Source packet: {name}\n", encoding="utf-8")
            output = root / "lab_inbox/review.zip"
            digest = package(root, output)
            self.assertEqual(64, len(digest))
            with ZipFile(output) as archive:
                self.assertEqual(list(MEMBERS), archive.namelist())
            with self.assertRaises(FileExistsError):
                package(root, output)


if __name__ == "__main__":
    unittest.main()
