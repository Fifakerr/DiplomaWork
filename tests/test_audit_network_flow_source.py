import tempfile
import unittest
from pathlib import Path

from audit_network_flow_source import audit_csv


class NetworkFlowSourceAuditTests(unittest.TestCase):
    def test_counts_ssh_labels_by_destination_port_without_inventing_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.csv"
            path.write_text(
                "Dst Port,Protocol,Timestamp,Label\n"
                "22,6,14/02/2018 02:01:50,SSH-Bruteforce\n"
                "21,6,14/02/2018 02:02:00,SSH-Bruteforce\n"
                "22,6,14/02/2018 09:00:00,Benign\n"
                "22,6,05/01/1970 01:00:00,Benign\n",
                encoding="utf-8",
            )
            result = audit_csv(path)
        self.assertEqual(4, result["total_data_rows"])
        self.assertEqual(0, result["malformed_rows"])
        self.assertEqual({"22/6": 1, "21/6": 1},
                         result["ssh_label_port_protocol_counts"])
        self.assertEqual({"Benign": 2, "SSH-Bruteforce": 1},
                         result["port22_label_counts"])
        self.assertEqual({"05/01/1970": 1},
                         result["out_of_expected_day_counts"])
        self.assertFalse(result["has_source_ip"])
        self.assertFalse(result["has_destination_ip"])
        self.assertFalse(result["has_source_port"])

    def test_rejects_missing_required_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.csv"
            path.write_text("Dst Port,Protocol,Timestamp\n22,6,14/02/2018\n")
            with self.assertRaisesRegex(ValueError, "required"):
                audit_csv(path)


if __name__ == "__main__":
    unittest.main()
