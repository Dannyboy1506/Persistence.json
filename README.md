<div align="center">

<h1>persistence.json</h1>

<p><strong>A community-maintained, machine-readable database of OS persistence indicators of compromise,<br>mapped to MITRE ATT&CK and ready to drop into your detection pipeline.</strong></p>

[![Indicators](https://img.shields.io/badge/indicators-28-blue?style=flat-square)](indicators/)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20·%20Linux%20·%20macOS-informational?style=flat-square)](#coverage)
[![Schema](https://img.shields.io/badge/schema-JSON%20Schema%20Draft%207-orange?style=flat-square)](schema/indicator.schema.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Contributions Welcome](https://img.shields.io/badge/contributions-welcome-brightgreen?style=flat-square)](CONTRIBUTING.md)
[![CI](https://img.shields.io/github/actions/workflow/status/YOUR_USERNAME/persistence.json/validate.yml?label=validation&style=flat-square)](.github/workflows/validate.yml)

</div>

---

## What is this?

Persistence is where attackers live between reboots. It's also where defenders win or lose — find the foothold and the intrusion unravels. But persistence knowledge is scattered across blog posts, MITRE pages, and tribal memory.

**persistence.json** puts it all in one place, in one format:

- **Structured JSON** — every indicator typed and validated against a formal schema
- **MITRE ATT&CK mapped** — technique IDs, tactic, sub-technique relationships
- **Detection-ready** — inline Sigma rules, PowerShell/Bash snippets, Splunk queries
- **Threat intel enriched** — known threat actors and malware families per technique
- **PR-driven** — the community adds indicators, CI validates them, quality is enforced

This is a **data resource**, not a tool. Import it into your SIEM, feed it into your threat hunting platform, parse it in your scripts, or just read it to level up your knowledge.

---

## Coverage

### Windows

| ID | Technique | Severity |
|----|-----------|----------|
| [PJSON-0001](indicators/windows/PJSON-0001-registry-run-keys.json) | Registry Run Keys | High |
| [PJSON-0002](indicators/windows/PJSON-0002-scheduled-tasks.json) | Scheduled Task Abuse | High |
| [PJSON-0003](indicators/windows/PJSON-0003-wmi-event-subscription.json) | WMI Event Subscription | **Critical** |
| [PJSON-0008](indicators/windows/PJSON-0008-dll-search-order-hijacking.json) | DLL Search Order Hijacking | High |
| [PJSON-0009](indicators/windows/PJSON-0009-startup-folder.json) | Startup Folder Persistence | Medium |
| [PJSON-0010](indicators/windows/PJSON-0010-windows-service.json) | Malicious Windows Service Creation | **Critical** |
| [PJSON-0011](indicators/windows/PJSON-0011-com-hijacking.json) | COM Object Hijacking | High |
| [PJSON-0012](indicators/windows/PJSON-0012-winlogon-helper.json) | Winlogon Helper DLL / Notify Package | **Critical** |
| [PJSON-0013](indicators/windows/PJSON-0013-lsass-ssp.json) | LSASS Authentication & Security Support Providers | **Critical** |
| [PJSON-0014](indicators/windows/PJSON-0014-kernel-driver.json) | Malicious Kernel Driver / BYOVD Rootkit | **Critical** |
| [PJSON-0015](indicators/windows/PJSON-0015-office-addin.json) | Microsoft Office Add-in and Template Persistence | High |
| [PJSON-0021](indicators/windows/PJSON-0021-appinit-dlls.json) | AppInit_DLLs Registry Injection | High |
| [PJSON-0022](indicators/windows/PJSON-0022-ifeo-debugger.json) | IFEO Debugger Hijacking (Sticky Keys Backdoor) | **Critical** |
| [PJSON-0026](indicators/windows/PJSON-0026-bootkit-uefi.json) | Bootkit and Pre-OS Persistence (MBR/VBR/UEFI) | **Critical** |

### Linux

| ID | Technique | Severity |
|----|-----------|----------|
| [PJSON-0004](indicators/linux/PJSON-0004-cron-persistence.json) | Cron Job Persistence | High |
| [PJSON-0005](indicators/linux/PJSON-0005-systemd-service.json) | Malicious Systemd Service or Timer | High |
| [PJSON-0017](indicators/linux/PJSON-0017-pam-module.json) | Linux PAM Module Backdoor | **Critical** |
| [PJSON-0018](indicators/linux/PJSON-0018-shell-profiles.json) | Shell Profile and RC File Persistence | Medium |
| [PJSON-0019](indicators/linux/PJSON-0019-ld-preload.json) | LD_PRELOAD and Dynamic Linker Hijacking | **Critical** |
| [PJSON-0023](indicators/linux/PJSON-0023-kernel-module.json) | Malicious Linux Kernel Module (LKM Rootkit) | **Critical** |
| [PJSON-0028](indicators/linux/PJSON-0028-rc-local-sysv.json) | rc.local and SysV Init Script Persistence | High |

### macOS

| ID | Technique | Severity |
|----|-----------|----------|
| [PJSON-0006](indicators/macos/PJSON-0006-launchagent-launchdaemon.json) | LaunchAgent and LaunchDaemon Abuse | High |
| [PJSON-0024](indicators/macos/PJSON-0024-login-items.json) | Login Items and Background Task Management | High |

### Cross-Platform / Cloud

| ID | Technique | Platform | Severity |
|----|-----------|----------|----------|
| [PJSON-0007](indicators/cross-platform/PJSON-0007-ssh-authorized-keys.json) | SSH Authorized Keys Injection | Linux · macOS | **Critical** |
| [PJSON-0016](indicators/cross-platform/PJSON-0016-browser-extension.json) | Malicious Browser Extension | All | High |
| [PJSON-0020](indicators/containers/PJSON-0020-container-kubernetes.json) | Container and Kubernetes Persistence | Linux · Cloud | **Critical** |
| [PJSON-0025](indicators/cross-platform/PJSON-0025-git-hooks-cicd.json) | Git Hooks and CI/CD Pipeline Persistence | All | High |
| [PJSON-0027](indicators/cross-platform/PJSON-0027-cloud-identity.json) | Cloud Identity and Serverless Persistence (AWS/GCP/Azure) | Cloud | **Critical** |

> **28 indicators across 5 platforms.** [Submit yours →](CONTRIBUTING.md)

---

## Structure of an Indicator

Every entry is a single JSON file following a [strict schema](schema/indicator.schema.json). Here's what one looks like:

```json
{
  "id": "PJSON-0003",
  "name": "WMI Event Subscription",
  "description": "Adversaries abuse the WMI eventing system to establish fileless,
                  registry-free persistence...",

  "platform": ["windows"],
  "technique_id": "T1546.003",
  "technique_name": "Event Triggered Execution: Windows Management Instrumentation Event Subscription",
  "tactic": "persistence",

  "indicators": {
    "wmi_subscriptions": [
      {
        "namespace": "root\\subscription",
        "filter_pattern": "ActiveScriptEventConsumer with encoded ScriptText",
        "notes": "High-fidelity — very few legitimate uses"
      }
    ],
    "file_paths": [
      {
        "path": "C:\\Windows\\System32\\wbem\\Repository\\",
        "notes": "Check modified timestamps for recent changes"
      }
    ]
  },

  "detection": {
    "sigma_rule": "title: WMI Event Subscription Created\n...",
    "powershell_detection": "Get-WMIObject -Namespace root\\subscription -Class __EventFilter | ...",
    "notes": "Enable Sysmon Event IDs 20, 21, 22 for WMI persistence detection"
  },

  "severity": "critical",
  "prevalence": "moderate",
  "false_positive_risk": "low",

  "threat_actors": ["APT29", "APT33", "Turla"],
  "malware_families": ["Cobalt Strike", "Empire", "PowerSploit"],

  "tags": ["wmi", "fileless", "registry-free", "advanced"],
  "references": [
    {
      "title": "MITRE ATT&CK: T1546.003",
      "url": "https://attack.mitre.org/techniques/T1546/003/"
    }
  ],

  "contributed_by": "persistence-json",
  "created": "2024-01-15",
  "modified": "2024-06-01"
}
```

**Supported indicator types:** `registry_keys` · `file_paths` · `scheduled_tasks` · `services` · `cron_jobs` · `plist_keys` · `wmi_subscriptions` · `startup_folders` · `environment_variables` · `network_indicators`

---

## Using the Data

### In Python

```python
import json
from pathlib import Path

# Load all indicators
indicators = []
for path in Path("indicators").rglob("*.json"):
    with open(path) as f:
        indicators.append(json.load(f))

# Filter by platform and severity
critical_windows = [
    i for i in indicators
    if "windows" in i["platform"] and i["severity"] == "critical"
]

# Extract all Sigma rules
sigma_rules = [
    i["detection"]["sigma_rule"]
    for i in indicators
    if i.get("detection", {}).get("sigma_rule")
]
```

### With the search CLI

```bash
# Install dependency
pip install jsonschema

# List all indicators
python3 tools/search.py --list

# Filter by platform
python3 tools/search.py --platform linux

# Filter by MITRE technique
python3 tools/search.py --technique T1547

# Filter by severity
python3 tools/search.py --severity critical

# Filter by threat actor
python3 tools/search.py --actor "APT29"

# Full-text search
python3 tools/search.py --keyword "fileless"

# Output as JSON for piping
python3 tools/search.py --platform windows --json | jq '.[].technique_id'

# Full details for one indicator
python3 tools/search.py --id PJSON-0003 --verbose
```

### As a SIEM data source

```bash
# Pull all Sigma rules to a directory for use with sigma-cli
python3 - <<'EOF'
import json, re
from pathlib import Path

out = Path("sigma_rules")
out.mkdir(exist_ok=True)

for path in Path("indicators").rglob("*.json"):
    d = json.load(open(path))
    rule = d.get("detection", {}).get("sigma_rule")
    if rule:
        fname = out / f"{d['id']}.yml"
        fname.write_text(rule)
        print(f"Wrote {fname}")
EOF
```

### In a threat hunting notebook

```python
import json, pandas as pd
from pathlib import Path

rows = []
for p in Path("indicators").rglob("*.json"):
    d = json.load(open(p))
    rows.append({
        "id":           d["id"],
        "name":         d["name"],
        "platform":     ", ".join(d["platform"]),
        "technique_id": d["technique_id"],
        "severity":     d["severity"],
        "fp_risk":      d.get("false_positive_risk", "unknown"),
        "actors":       len(d.get("threat_actors", [])),
        "has_sigma":    bool(d.get("detection", {}).get("sigma_rule")),
        "has_ps":       bool(d.get("detection", {}).get("powershell_detection")),
        "has_bash":     bool(d.get("detection", {}).get("bash_detection")),
    })

df = pd.DataFrame(rows)
print(df.sort_values("severity"))
```

---

## Validating Your Contributions

CI runs automatically on every PR, but you can validate locally before pushing:

```bash
pip install jsonschema

# Validate all indicators
python3 tools/validate.py

# Validate a single file
python3 tools/validate.py --file indicators/windows/PJSON-0042-my-technique.json

# Strict mode (warnings become failures)
python3 tools/validate.py --strict
```

The validator checks:
- ✔ Valid JSON and schema conformance
- ✔ ID uniqueness across the entire database
- ✔ Filename/ID consistency
- ✔ Platform/directory alignment
- ✔ Date field validity
- ✔ At least one indicator type populated
- ✔ Reference URL format
- ⚠ Missing recommended fields (warnings)
- ⚠ Short descriptions (warnings)

---

## Contributing

We actively want your knowledge in here. Whether it's a brand-new technique you found in an IR engagement, a better Sigma rule for an existing entry, or threat actor attribution — all of it makes this database more useful for everyone.

**Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.**

The short version:
1. Find the next available `PJSON-NNNN` ID
2. Create your JSON file in the right platform subdirectory
3. Run `python3 tools/validate.py --file your-file.json`
4. Open a PR

---

## Roadmap

- [ ] More Windows techniques: DLL hijacking, Boot/MBR, COM object abuse, AppInit DLLs
- [ ] More Linux techniques: LD_PRELOAD, PAM modules, kernel modules, `~/.bashrc` injection
- [ ] More macOS techniques: login items, kernel extensions, browser extensions
- [ ] Container/cloud persistence: Kubernetes, Lambda, GitHub Actions abuse
- [ ] Static web UI for browsing indicators without cloning the repo
- [ ] NPM/PyPI packages for zero-setup data access
- [ ] ATT&CK Navigator layer export

---

## Related Projects

- [Sysinternals Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns) — the gold standard Windows persistence checker
- [MITRE ATT&CK](https://attack.mitre.org/tactics/TA0003/) — the framework we map to
- [Sigma](https://github.com/SigmaHQ/sigma) — community SIEM detection rules
- [Awesome Malware Analysis](https://github.com/rshipp/awesome-malware-analysis) — broader threat intelligence resources

---

## License

Code (tools, schema): [MIT License](LICENSE)

Data (indicators/): [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) — use it freely, attribution appreciated.

---

<div align="center">
<sub>Built by the community, for defenders. Star it if it's useful. PR it if you know something we don't.</sub>
</div>
