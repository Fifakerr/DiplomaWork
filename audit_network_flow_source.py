"""Stream an external CICFlowMeter CSV to assess network-case suitability.

This script records source properties and label/port counts. It does not train
or score a detector, infer an SSH authentication outcome, or assign a split.
"""

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path


REQUIRED_COLUMNS = ("Dst Port", "Protocol", "Timestamp", "Label")
SSH_LABEL = "SSH-Bruteforce"
EXPECTED_DAY = "14/02/2018"


def audit_csv(path):
    path = Path(path)
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    labels = Counter()
    port22_labels = Counter()
    ssh_label_ports = Counter()
    ssh_label_hours = Counter()
    out_of_day = Counter()
    first_by_label = {}
    last_by_label = {}
    malformed_rows = 0
    total_rows = 0
    first_row = None
    last_row = None
    with path.open("r", encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream)
        header = next(reader, None)
        if header is None or len(header) != len(set(header)):
            raise ValueError("missing or duplicate CSV header fields")
        if any(field not in header for field in REQUIRED_COLUMNS):
            raise ValueError("required CICFlowMeter fields are missing")
        indexes = {field: header.index(field) for field in REQUIRED_COLUMNS}
        for row in reader:
            total_rows += 1
            if len(row) != len(header):
                malformed_rows += 1
                continue
            line_number = total_rows + 1
            label = row[indexes["Label"]].strip()
            port = row[indexes["Dst Port"]].strip()
            protocol = row[indexes["Protocol"]].strip()
            timestamp = row[indexes["Timestamp"]].strip()
            descriptor = {
                "line": line_number,
                "timestamp_as_published": timestamp,
                "destination_port": port,
                "protocol": protocol,
                "label": label,
            }
            if first_row is None:
                first_row = descriptor
            last_row = descriptor
            labels[label] += 1
            first_by_label.setdefault(label, descriptor)
            last_by_label[label] = descriptor
            date_part = timestamp.split(" ", 1)[0]
            if date_part != EXPECTED_DAY:
                out_of_day[date_part] += 1
            if port == "22":
                port22_labels[label] += 1
            if label == SSH_LABEL:
                ssh_label_ports[f"{port}/{protocol}"] += 1
                time_part = timestamp.rsplit(" ", 1)[-1]
                hour = time_part.split(":", 1)[0]
                ssh_label_hours[hour] += 1
    return {
        "schema_version": 1,
        "source_file_name": path.name,
        "source_size_bytes": path.stat().st_size,
        "source_sha256": digest.hexdigest(),
        "header_field_count": len(header),
        "has_source_ip": "Src IP" in header or "Source IP" in header,
        "has_destination_ip": "Dst IP" in header or "Destination IP" in header,
        "has_source_port": "Src Port" in header or "Source Port" in header,
        "total_data_rows": total_rows,
        "malformed_rows": malformed_rows,
        "coincides_with_excel_data_row_limit": total_rows == 1_048_575,
        "label_counts": dict(sorted(labels.items())),
        "port22_label_counts": dict(sorted(port22_labels.items())),
        "ssh_label_port_protocol_counts": dict(sorted(ssh_label_ports.items())),
        "ssh_label_hour_counts_as_published": dict(sorted(ssh_label_hours.items())),
        "out_of_expected_day_counts": dict(sorted(out_of_day.items())),
        "first_row": first_row,
        "last_row": last_row,
        "first_by_label": first_by_label,
        "last_by_label": last_by_label,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    summary = audit_csv(args.source)
    result = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
        print(f"Audited {summary['total_data_rows']} rows: {args.output}")
    else:
        print(result, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
