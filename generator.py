
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "input" / "crypto-report.json"

# Read the scanner report
with open(INPUT_FILE, "r", encoding="utf-8") as file:
    report = json.load(file)

# Extract cryptographic findings
for scanned_file in report["files"]:

    print("\nFile:", scanned_file["file_path"])
    print("Language:", scanned_file["language"])

    for finding in scanned_file["algorithms"]:

        print("Algorithm:", finding["algorithm"])
        print("Risk:", finding["risk"])
        print("Key size:", finding["key_bits"])
        print("-------------------------")
