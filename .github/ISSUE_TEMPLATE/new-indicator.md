---
name: New Indicator Submission
about: Submit a new persistence indicator for review
title: "[NEW] PJSON-XXXX: <Technique Name>"
labels: new-indicator
assignees: ''
---

## Indicator Overview

**Technique name:**
**MITRE ATT&CK ID:**
**Platform(s):** <!-- windows / linux / macos / cross-platform -->
**Severity:** <!-- critical / high / medium / low -->

## Description

<!-- Explain how this persistence mechanism works in 2–5 sentences -->

## Why This Isn't Already Covered

<!-- Check existing indicators before submitting. What makes this distinct? -->

## Indicators of Compromise

<!-- List the registry keys, file paths, scheduled tasks, etc. -->

## Detection Approach

<!-- How would a defender detect this? PowerShell snippet, Sigma rule, log source, etc. -->

## References

- [ ] MITRE ATT&CK link
- Other references:

## Checklist

- [ ] I have run `python3 tools/validate.py --file my-file.json` and it passes
- [ ] The ID follows the `PJSON-NNNN` format (use the next available number)
- [ ] At least one reference is included
- [ ] The indicator is not a duplicate of an existing entry
