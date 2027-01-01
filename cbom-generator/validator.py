
import json
import sys
from pathlib import Path
from jsonschema import Draft7Validator
from referencing import Registry
from referencing.jsonschema import DRAFT7

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_DIR = BASE_DIR / "schemas"
CBOM_FILE = BASE_DIR / "output" / "cbom.json"


def load_json(path):
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def main():

    schema = load_json(SCHEMA_DIR / "bom-1.6.schema.json")
    cbom = load_json(CBOM_FILE)

    registry = Registry()

    for path in SCHEMA_DIR.glob("*.json"):

        data = load_json(path)
        resource = DRAFT7.create_resource(data)

        for protocol in ["http", "https"]:
            uri = f"{protocol}://cyclonedx.org/schema/{path.name}"
            registry = registry.with_resource(uri, resource)

        if "$id" in data:
            registry = registry.with_resource(
                data["$id"], resource
            )

    Draft7Validator.check_schema(schema)

    validator = Draft7Validator(
        schema,
        registry=registry,
        format_checker=Draft7Validator.FORMAT_CHECKER
    )

    errors = list(validator.iter_errors(cbom))

    if cbom.get("specVersion") != "1.6":
        print("FAILED: Incorrect specification version")
        return 1

    if errors:
        print("VALIDATION FAILED")

        for error in errors:
            print(error.json_path, error.message)

        return 1

    refs = [
        component["bom-ref"]
        for component in cbom.get("components", [])
    ]

    refs.append(cbom["metadata"]["component"]["bom-ref"])

    if len(refs) != len(set(refs)):
        print("FAILED: Duplicate component references")
        return 1

    for dependency in cbom.get("dependencies", []):
        for ref in [
            dependency["ref"],
            *dependency.get("dependsOn", [])
        ]:
            if ref not in refs:
                print("FAILED: Unknown dependency:", ref)
                return 1

    print("Validation status: PASSED")
    print("CycloneDX specification: 1.6")
    print("Total components:", len(cbom["components"]))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print("Validation error:", error)
        sys.exit(1)
