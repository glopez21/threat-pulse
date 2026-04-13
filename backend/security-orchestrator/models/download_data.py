#!/usr/bin/env python3
"""
Download and process CVE data for model training.

Downloads from:
- CIRCL/vulnerability-scores (recommended for severity classification)
- NVD CVE & CWE dataset

Saves to data/ folder.
"""

import json
import os
from pathlib import Path

print("=" * 60)
print("CVE Data Downloader")
print("=" * 60)

DATA_DIR = Path(__file__).parent / "data"
DATA_DIR.mkdir(exist_ok=True)

# Download CIRCL vulnerability-scores
print("\n[*] Downloading CIRCL/vulnerability-scores...")
print("    (678,594 vulnerabilities with CVSS scores)")
print("    This may take a few minutes...")

try:
    from datasets import load_dataset

    # Download dataset (will cache locally)
    ds = load_dataset("CIRCL/vulnerability-scores", split="train")

    print(f"    Downloaded {len(ds)} records")

    # Convert to list and extract relevant fields
    processed = []

    for i, record in enumerate(ds):
        if i % 10000 == 0:
            print(f"    Processing record {i}/{len(ds)}...")

        # Extract relevant fields
        cve_id = record.get("id", "")
        description = record.get("description", "")
        title = record.get("title", "")

        # Combine title and description
        if not description and title:
            description = title

        # Get CVSS score from various versions
        cvss = (
            record.get("cvss_v4_0")
            or record.get("cvss_v3_1")
            or record.get("cvss_v3_0")
            or record.get("cvss_v2_0", 0)
        )

        # Convert severity based on CVSS
        if cvss:
            if cvss >= 9.0:
                severity = "CRITICAL"
            elif cvss >= 7.0:
                severity = "HIGH"
            elif cvss >= 4.0:
                severity = "MEDIUM"
            else:
                severity = "LOW"
        else:
            continue  # Skip if no CVSS score

        # Only keep records with descriptions
        if description and severity and len(description) > 20:
            processed.append(
                {
                    "cve_id": cve_id,
                    "description": description[:500],  # Limit length
                    "severity": severity,
                    "cvss": cvss,
                    "source": record.get("source", ""),
                }
            )

    print(f"    Processed {len(processed)} valid records")

    # Save to JSON
    output_file = DATA_DIR / "cve_data.json"
    with open(output_file, "w") as f:
        json.dump(processed, f, indent=2)

    print(f"    Saved to {output_file}")

    # Show sample
    print("\n[*] Sample records:")
    for i in range(min(3, len(processed))):
        rec = processed[i]
        print(f"  {i + 1}. {rec['cve_id']} - {rec['severity']}")
        print(f"     {rec['description'][:80]}...")

    print("\n[+] Download complete!")
    print(f"    Total records: {len(processed)}")

except Exception as e:
    print(f"    Error: {e}")
    print("\n[*] Trying alternative: NVD dataset...")

    try:
        from datasets import load_dataset

        ds = load_dataset("stasvinokur/cve-and-cwe-dataset-1999-2025", split="train")

        print(f"    Downloaded {len(ds)} records")

        processed = []

        for i, record in enumerate(ds):
            description = record.get("DESCRIPTION", "")
            severity = record.get("SEVERITY", "")

            if description and severity and len(description) > 20:
                processed.append(
                    {
                        "cve_id": record.get("CVE-ID", ""),
                        "description": description[:500],
                        "severity": severity,
                        "cvss": record.get("CVSS-V3", record.get("CVSS-V2", None)),
                        "cwe": record.get("CWE-ID", ""),
                    }
                )

        output_file = DATA_DIR / "cve_data.json"
        with open(output_file, "w") as f:
            json.dump(processed, f, indent=2)

        print(f"    Saved {len(processed)} records to {output_file}")
        print("\n[+] Download complete!")

    except Exception as e2:
        print(f"    Error: {e2}")
        print("\n[!] Could not download datasets. Install requirements:")
        print("    pip install datasets")
        print("\n    Or download manually from:")
        print("    https://huggingface.co/datasets/CIRCL/vulnerability-scores")
        print(
            "    https://huggingface.co/datasets/stasvinokur/cve-and-cwe-dataset-1999-2025"
        )
