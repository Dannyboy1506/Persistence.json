# Contributing to persistence.json

First off — thank you. This project only gets better with community contributions.

## What We're Looking For

- **New indicators**: persistence mechanisms not yet in the database
- **Improved detection**: better Sigma rules, PowerShell snippets, Splunk queries
- **Threat intel enrichment**: threat actors or malware families that use existing techniques
- **False positive guidance**: real-world cases that help defenders tune detections
- **Schema improvements**: new indicator types or fields that would add value
- **Tool improvements**: enhancements to the validator or search CLI

## What We Don't Want

- Indicators that are purely theoretical with no real-world usage evidence
- Duplicates of existing entries (check first with `python3 tools/search.py --list`)
- Low-effort entries with minimal descriptions or no references
- Offensive tooling, exploit code, or payloads

---

## Adding a New Indicator

### 1. Find the next available ID

```bash
python3 tools/search.py --list | tail -10
```

### 2. Create your file

Create a new `.json` file in the correct platform subdirectory:

```
indicators/
├── windows/          ← Windows-only techniques
├── linux/            ← Linux-only techniques
├── macos/            ← macOS-only techniques
└── cross-platform/   ← Techniques that work on 2+ platforms
```

**File naming convention:** `PJSON-NNNN-short-slug.json`

Example: `PJSON-0042-dll-search-order-hijacking.json`

### 3. Use the schema

Every field is documented in [`schema/indicator.schema.json`](schema/indicator.schema.json).

At minimum, your entry must include:
- `id`, `name`, `description`
- `platform`, `technique_id`, `technique_name`, `tactic`
- At least one entry in `indicators` (registry keys, file paths, etc.)
- `severity`
- At least one `reference`
- `contributed_by` (your GitHub username)
- `created` and `modified` dates (ISO 8601: `YYYY-MM-DD`)

### 4. Validate your file

```bash
pip install jsonschema
python3 tools/validate.py --file indicators/windows/PJSON-XXXX-your-file.json
```

Fix all errors before opening a PR. Warnings are acceptable but should be addressed where possible.

### 5. Open a Pull Request

- Title format: `[NEW] PJSON-XXXX: Technique Name`
- Include a brief description of the technique and why it's worth adding
- CI will automatically validate your entry

---

## Improving an Existing Indicator

Open a PR with a clear title and explain what you changed and why. For detection improvements, include evidence that the new rule/query works (e.g. tested against a known-bad log sample, or reduced false positives in your environment).

---

## Code Style

- JSON: 2-space indentation, UTF-8, Unix line endings
- Python tools: follow PEP 8, type hints encouraged
- Descriptions: clear, technical, written for a defender audience

---

## Code of Conduct

Be respectful. This is a defensive security project. We do not accept content that facilitates offensive operations against systems the contributor does not own.
