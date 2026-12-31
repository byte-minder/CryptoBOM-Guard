
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "input" / "crypto-report.json"
OUTPUT_FILE = BASE_DIR / "output" / "normalized-findings.json"

with INPUT_FILE.open(encoding="utf-8") as file:
    report = json.load(file)

findings = []
libraries = []

for scanned_file in report["files"]:

    for finding in scanned_file.get("algorithms", []):
        findings.append({
            **finding,
            "finding_id": f"finding-{len(findings) + 1}",
            "file_path": scanned_file["file_path"],
            "language": scanned_file["language"],
            "service_id": scanned_file.get("service_id"),
            "owner": scanned_file.get("owner")
        })

    for library in scanned_file.get("imports", []):
        libraries.append({
            **library,
            "file_path": scanned_file["file_path"],
            "language": scanned_file["language"]
        })

normalized = {
    "project": report["project"],
    "scanner_version": report["version"],
    "scanner_schema_version": report["schema_version"],
    "scan_target": report["scan_target"],
    "scan_complete": report["scan_complete"],
    "overall_risk": report["overall_risk"],
    "total_findings": len(findings),
    "total_libraries": len(libraries),
    "findings": findings,
    "libraries": libraries,
    "disclaimer": report["disclaimer"]
}

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(normalized, file, indent=4)

print("Normalization completed!")
print("Algorithm findings:", len(findings))
print("Library imports:", len(libraries))
print("Output:", OUTPUT_FILE)
