# Lab 06 – Microsoft Defender ASR Rules and Event Investigation
## Overview

This lab examines Microsoft Defender Attack Surface Reduction (ASR) configuration and related event telemetry.

The investigation focuses on retrieving configured ASR rule identifiers and action values, inspecting Defender exclusions, reviewing Controlled Folder Access configuration, and querying ASR-related events in the Windows Defender Operational log.

The lab uses a read-only approach. No ASR rules were enabled, disabled, or modified. No exclusions were added or removed, and no activity was deliberately generated to trigger a security block.

## Environment

| Component | Details |
|---|---|
| Hostname | `DESKTOP-9MMM37V` |
| Operating System | Windows 11 Pro |
| PowerShell | 7.7.0 |
| Collection Date | 08 December 2026 |
| Lab Directory | `C:\EPP-EDR-Labs\Lab06` |
| Event Log | `Microsoft-Windows-Windows Defender/Operational` |

## Objectives

- Understand the purpose of Attack Surface Reduction.
- Inspect the ASR rule identifiers and corresponding action values exposed by Defender preferences.
- Distinguish Block, Audit, Warn, Disabled, and Not Configured modes.
- Review standard Defender exclusions and ASR-specific exclusions.
- Examine Controlled Folder Access configuration.
- Query ASR block, audit, and Warn-mode override events.
- Review Defender configuration-change events.
- Build a chronological timeline of the returned events.
- Document collection limitations and avoid unsupported conclusions.

## Key findings

### 1. Defender protection state

The endpoint reported:

| Property | Observed value |
|---|---|
| `AMServiceEnabled` | `True` |
| `AMRunningMode` | `SxS Passive Mode` |
| `AntivirusEnabled` | `True` |
| `RealTimeProtectionEnabled` | `False` |
| `BehaviorMonitorEnabled` | `False` |
| `IoavProtectionEnabled` | `False` |
| `NISEnabled` | `False` |
| `IsTamperProtected` | `True` |
| Antivirus signature version | `1.463.656.0` |
| Signature last updated | `07-12-2026 21:32:10` |

The reported passive operating mode and disabled protection properties are important context. The presence of Defender preferences does not, by itself, demonstrate active enforcement.

### 2. ASR rule configuration

The following properties were queried:

- `AttackSurfaceReductionRules_Ids`
- `AttackSurfaceReductionRules_Actions`
- `AttackSurfaceReductionOnlyExclusions`

All three properties displayed blank in the raw preference output.

No ASR rule ID/action pairs were established by this collection.

**Inventory quality note:** The initial inventory script generated a 72-byte CSV containing a blank rule/action row. This happened because empty values were wrapped with `@(...)`, causing PowerShell to treat a null value as a one-element array. The CSV must not be interpreted as proof of an ASR rule configuration. A corrected validation is documented in `troubleshooting-notes.md`.

### 3. Defender exclusions

The exclusion report displayed two path exclusions:

```text
C:\CompromisedWorkstationLab
C:\RansomwareDefenseLab
```

The raw `AttackSurfaceReductionOnlyExclusions` property displayed blank.

The exclusion-report script did not correctly represent empty/null properties. Therefore, the output establishes the two displayed path exclusions but does not conclusively validate every exclusion category.

The purpose and authorization of the two paths were not established by this query. Their names alone do not establish malicious activity.

### 4. Controlled Folder Access

The following values were returned:

| Property | Result |
|---|---|
| `EnableControlledFolderAccess` | `0` |
| `ControlledFolderAccessProtectedFolders` | Blank |
| `ControlledFolderAccessAllowedApplications` | Blank |

Value `0` represents Disabled for Controlled Folder Access.

The protected-folders and allowed-applications properties did not display additional configured entries. This does not mean that Windows has no default protected folders; the property concerns configured folder entries.

### 5. Defender Operational log

The event log was enabled and reported 3,291 records.

The following event categories were queried:

| Event ID | Purpose | Result |
|---|---|---|
| 1121 | ASR block | No output displayed |
| 1122 | ASR audit | No output displayed |
| 1129 | Warn-mode user override | No output displayed |
| 5007 | Defender configuration change | Latest 50 records returned |

The 1121, 1122, and 1129 output files were each 0 bytes.

The original commands used `-ErrorAction SilentlyContinue`, so diagnostic queries without error suppression are needed before treating the empty results as definitively verified no-match results.

### 6. Event ID 5007 observations

The latest 50 Event ID 5007 records covered:

- Earliest displayed record: `05-12-2026 11:17:44`
- Latest displayed record: `08-12-2026 06:21:45`

The messages included changes involving:

- `UX Configuration\ToastOrSsoTrigger`
- `CoreService\WdConfigHash`
- `Features\EcsConfigs`
- `Features\Controls`

Some `Features\Controls` entries were removed in the returned records on 06 December and entries were recorded again on 08 December.

These internal control names and numeric values were not mapped to specific ASR rules by the collected evidence. They must not be interpreted as confirmed ASR rule changes without additional supporting information.

Event ID 5007 establishes that Defender recorded a configuration change. It does not independently identify the initiating user or process, or prove malicious tampering.

## Investigation workflow

1. Created the Lab 06 directory structure.
2. Captured system and Defender protection information.
3. Queried ASR rule IDs, actions, and ASR-only exclusions.
4. Attempted to build an ASR rule inventory.
5. Inspected standard and ASR-specific exclusion properties.
6. Retrieved Controlled Folder Access preferences.
7. Verified the Defender Operational log.
8. Queried Event IDs 1121, 1122, and 1129.
9. Retrieved the latest 50 Event ID 5007 records.
10. Built a consolidated event timeline.
11. Created an evidence inventory.

## Evidence structure

```text
Lab06/
├── evidence/
│   ├── system-information.txt
│   ├── defender-protection-status.txt
│   ├── asr-preference-raw.txt
│   ├── asr-rule-inventory.csv
│   ├── defender-and-asr-exclusions.txt
│   ├── controlled-folder-access-status.txt
│   └── defender-event-log-status.txt
├── logs/
│   ├── asr-block-events-1121.txt
│   ├── asr-audit-events-1122.txt
│   ├── asr-warn-override-events-1129.txt
│   └── defender-configuration-events-5007.txt
├── analysis/
│   └── asr-event-timeline.txt
└── reports/
    └── evidence-inventory.csv
```

The initial `asr-rule-inventory.csv` is retained as a collection artifact but is not a valid inventory because it contains a blank row generated by the script's null-handling issue. See the troubleshooting notes for a corrected validation.

## Investigation conclusion

The lab successfully collected Defender protection-state information, exclusion information, Controlled Folder Access preferences, and configuration-change telemetry.

The queried ASR rule properties displayed no values, so no configured ASR rule ID/action pairs could be established. The initial inventory script generated an invalid blank row, which must not be treated as a rule configuration.

Two Defender path exclusions were displayed. The raw ASR-specific exclusion property was blank, but the exclusion-report script did not reliably represent empty properties.

No output was displayed for ASR Event IDs 1121, 1122, or 1129. The latest 50 Event ID 5007 records documented Defender configuration changes. Their internal control entries were not proven to correspond to specific ASR rules.

The endpoint reported `SxS Passive Mode`, with real-time protection and several other protection properties disabled. The lab therefore demonstrates configuration and event-log investigation, not validation of active ASR enforcement.

## Safety and scope

- No ASR rules were changed.
- No Defender exclusions were modified.
- No Controlled Folder Access settings were changed.
- No security services or drivers were stopped.
- No suspicious scripts or payloads were executed.
- No block or remediation was deliberately triggered.
- All collection was intended to be read-only.

## Related documentation

- [Investigation Notes](investigation-notes.md)
- [Troubleshooting Notes](troubleshooting-notes.md)
- [Timeline](timeline.md)
- [Concept](concept.md)
- [Lab Objectives](lab-objectives.md)
- [Lab Scenario](lab-scenario.md)

## Microsoft references

- [Attack Surface Reduction Rules Overview](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [Configure ASR Rules and Exclusions](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure)
- [Troubleshoot ASR Rules](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-asr)
- [ASR Events in Windows Event Viewer](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-windows-events)
- [Configure Controlled Folder Access](https://learn.microsoft.com/en-us/defender-endpoint/enable-controlled-folders)
