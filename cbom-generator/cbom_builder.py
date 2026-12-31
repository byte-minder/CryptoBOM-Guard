
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "output" / "normalized-findings.json"
OUTPUT_FILE = BASE_DIR / "output" / "cbom.json"

with INPUT_FILE.open(encoding="utf-8") as file:
    report = json.load(file)

PRIMITIVES = {
    "MD5": "hash",
    "SHA-1": "hash",
    "SHA-224": "hash",
    "SHA-256": "hash",
    "SHA-384": "hash",
    "SHA-512": "hash",
    "AES": "block-cipher",
    "DES": "block-cipher"
}

components = []
dependencies = []
file_refs = {}
file_assets = {}

def property_item(name, value):
    return {
        "name": f"cryptobom-guard:{name}",
        "value": str(value)
    }

def get_file_ref(path):
    if path not in file_refs:
        ref = f"file-{len(file_refs) + 1}"
        file_refs[path] = ref
        file_assets[ref] = []

        components.append({
            "type": "file",
            "bom-ref": ref,
            "name": path
        })

    return file_refs[path]

for finding in report["findings"]:

    algorithm = finding["algorithm"]
    ref = f"crypto-{finding['finding_id']}"

    crypto_properties = {
        "assetType": "algorithm"
    }

    primitive = PRIMITIVES.get(algorithm.upper())

    if primitive:
        crypto_properties["algorithmProperties"] = {
            "primitive": primitive
        }

    properties = [
        property_item(key, value)
        for key, value in finding.items()
        if value is not None
        and key not in ["algorithm", "finding_id"]
    ]

    components.append({
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": algorithm,
        "cryptoProperties": crypto_properties,
        "evidence": {
            "occurrences": [
                {"location": finding["file_path"]}
            ]
        },
        "properties": properties
    })

    file_ref = get_file_ref(finding["file_path"])
    file_assets[file_ref].append(ref)

for index, library in enumerate(report["libraries"], 1):

    ref = f"library-import-{index}"

    components.append({
        "type": "library",
        "bom-ref": ref,
        "name": library["library"],
        "evidence": {
            "occurrences": [
                {"location": library["file_path"]}
            ]
        },
        "properties": [
            property_item("evidence", "IMPORT_REFERENCE"),
            property_item("line", library.get("line", "Unknown"))
        ]
    })

    file_ref = get_file_ref(library["file_path"])
    file_assets[file_ref].append(ref)

dependencies.append({
    "ref": "scan-target",
    "dependsOn": list(file_refs.values())
})

for ref, assets in file_assets.items():
    dependencies.append({
        "ref": ref,
        "dependsOn": assets
    })

cbom = {
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "component": {
            "type": "application",
            "bom-ref": "scan-target",
            "name": report["scan_target"]
        },
        "properties": [
            property_item("scanner_version", report["scanner_version"]),
            property_item("overall_risk", report["overall_risk"]),
            property_item("disclaimer", report["disclaimer"]),
            property_item("relationship_basis", "Scanner-observed associations")
        ]
    },
    "components": components,
    "dependencies": dependencies
}

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    json.dump(cbom, file, indent=4)

print("CycloneDX CBOM generated!")
print("Specification: 1.6")
print("Cryptographic findings:", len(report["findings"]))
print("Total components:", len(components))
print("Output:", OUTPUT_FILE)
