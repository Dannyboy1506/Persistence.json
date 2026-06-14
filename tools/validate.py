#!/usr/bin/env python3
"""
persistence.json validator
Validates all indicator files against the JSON schema and checks for ID uniqueness,
cross-references, and data quality issues.

Usage:
    python3 tools/validate.py                    # validate all indicators
    python3 tools/validate.py --file path/to.json  # validate a single file
    python3 tools/validate.py --strict           # fail on warnings too
"""

import argparse
import json
import sys
import os
import re
from pathlib import Path
from datetime import date

try:
    import jsonschema
except ImportError:
    print("ERROR: jsonschema not installed. Run: pip install jsonschema")
    sys.exit(1)

# ── Paths ────────────────────────────────────────────────────────────────────

REPO_ROOT = Path(__file__).parent.parent
SCHEMA_PATH = REPO_ROOT / "schema" / "indicator.schema.json"
INDICATORS_DIR = REPO_ROOT / "indicators"

# ── ANSI colours ─────────────────────────────────────────────────────────────

GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def ok(msg):    print(f"  {GREEN}✔{RESET}  {msg}")
def warn(msg):  print(f"  {YELLOW}⚠{RESET}  {msg}")
def fail(msg):  print(f"  {RED}✘{RESET}  {msg}")
def info(msg):  print(f"  {CYAN}→{RESET}  {msg}")

# ── Schema loading ────────────────────────────────────────────────────────────

def load_schema():
    if not SCHEMA_PATH.exists():
        print(f"{RED}Schema not found at {SCHEMA_PATH}{RESET}")
        sys.exit(1)
    with open(SCHEMA_PATH) as f:
        return json.load(f)

# ── Single file validation ────────────────────────────────────────────────────

def validate_file(path: Path, schema: dict, strict: bool = False) -> tuple[bool, int]:
    """
    Validates a single indicator file.
    Returns (passed: bool, warning_count: int).
    """
    errors   = 0
    warnings = 0

    # 1. JSON parseable?
    try:
        with open(path) as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        fail(f"Invalid JSON: {e}")
        return False, 0

    # 2. Schema validation
    validator = jsonschema.Draft7Validator(schema)
    schema_errors = sorted(validator.iter_errors(data), key=lambda e: e.path)
    for err in schema_errors:
        field = " → ".join(str(p) for p in err.absolute_path) or "(root)"
        fail(f"Schema error at '{field}': {err.message}")
        errors += 1

    if errors:
        return False, warnings

    # 3. ID matches filename
    expected_id = re.match(r"(PJSON-\d{4})", path.name)
    if expected_id and data.get("id") != expected_id.group(1):
        fail(f"ID mismatch: file is '{path.name}' but id field is '{data.get('id')}'")
        errors += 1

    # 4. Platform matches directory
    platform_dir = path.parent.name  # e.g. "windows", "linux"
    if platform_dir in ("windows", "linux", "macos", "cross-platform"):
        if platform_dir not in data.get("platform", []):
            warn(f"File is in '{platform_dir}/' but platform field is {data['platform']}")
            warnings += 1

    # 5. Date fields: valid ISO 8601 and modified >= created
    try:
        created  = date.fromisoformat(data["created"])
        modified = date.fromisoformat(data["modified"])
        if modified < created:
            fail(f"modified ({data['modified']}) is before created ({data['created']})")
            errors += 1
        if modified > date.today():
            warn(f"modified date is in the future: {data['modified']}")
            warnings += 1
    except ValueError as e:
        fail(f"Invalid date: {e}")
        errors += 1

    # 6. At least one indicator type populated
    indicators = data.get("indicators", {})
    total_iocs = sum(len(v) for v in indicators.values() if isinstance(v, list))
    if total_iocs == 0:
        fail("indicators object has no entries — at least one indicator type required")
        errors += 1

    # 7. References: check URLs are not obviously broken
    for ref in data.get("references", []):
        url = ref.get("url", "")
        if not url.startswith(("https://", "http://")):
            warn(f"Reference URL looks malformed: {url}")
            warnings += 1

    # 8. Warn on missing optional-but-recommended fields
    recommended = ["detection", "severity", "prevalence", "threat_actors", "tags", "false_positive_notes"]
    for field in recommended:
        if not data.get(field):
            warn(f"Recommended field missing or empty: '{field}'")
            warnings += 1

    # 9. Description length quality check
    desc = data.get("description", "")
    if len(desc) < 80:
        warn(f"Description is very short ({len(desc)} chars) — consider expanding it")
        warnings += 1

    if errors:
        return False, warnings

    ok(f"{data['id']}  {data['name']}")
    return True, warnings

# ── Batch validation ──────────────────────────────────────────────────────────

def validate_all(strict: bool = False) -> bool:
    schema = load_schema()
    all_files = sorted(INDICATORS_DIR.rglob("*.json"))

    if not all_files:
        print(f"{YELLOW}No indicator files found in {INDICATORS_DIR}{RESET}")
        return False

    print(f"\n{BOLD}persistence.json — Indicator Validator{RESET}")
    print(f"Schema:     {SCHEMA_PATH.relative_to(REPO_ROOT)}")
    print(f"Indicators: {len(all_files)} files\n")

    passed       = 0
    failed       = 0
    total_warns  = 0
    seen_ids     = {}

    for path in all_files:
        rel = path.relative_to(REPO_ROOT)
        print(f"{BOLD}{rel}{RESET}")

        # Check ID uniqueness before full validation
        try:
            with open(path) as f:
                raw = json.load(f)
            ioc_id = raw.get("id")
            if ioc_id in seen_ids:
                fail(f"Duplicate ID '{ioc_id}' — also used in {seen_ids[ioc_id]}")
                failed += 1
                continue
            if ioc_id:
                seen_ids[ioc_id] = rel
        except Exception:
            pass

        ok_flag, warns = validate_file(path, schema, strict)
        total_warns += warns

        if ok_flag:
            passed += 1
        else:
            failed += 1

        print()

    # Summary
    print("─" * 50)
    print(f"  {GREEN}Passed:{RESET}   {passed}")
    print(f"  {RED}Failed:{RESET}   {failed}")
    print(f"  {YELLOW}Warnings:{RESET} {total_warns}")
    print()

    if failed:
        print(f"{RED}{BOLD}Validation FAILED — fix errors before opening a PR.{RESET}")
        return False

    if strict and total_warns:
        print(f"{YELLOW}{BOLD}Strict mode: warnings treated as failures.{RESET}")
        return False

    print(f"{GREEN}{BOLD}All indicators valid.{RESET}")
    return True

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Validate persistence.json indicators")
    parser.add_argument("--file", help="Validate a single file")
    parser.add_argument("--strict", action="store_true", help="Treat warnings as failures")
    args = parser.parse_args()

    if args.file:
        schema = load_schema()
        path   = Path(args.file)
        print(f"\n{BOLD}Validating: {path}{RESET}\n")
        ok_flag, _ = validate_file(path, schema, args.strict)
        sys.exit(0 if ok_flag else 1)
    else:
        success = validate_all(args.strict)
        sys.exit(0 if success else 1)

if __name__ == "__main__":
    main()
