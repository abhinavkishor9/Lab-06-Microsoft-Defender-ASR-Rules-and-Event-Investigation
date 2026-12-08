# Lab 06 – Investigation Timeline
## 1. Lab details

| Field | Details |
|---|---|
| Lab | Lab 06 – Microsoft Defender ASR Rules and Event Investigation |
| Host | `DESKTOP-9MMM37V` |
| Date | 08 December 2026 |
| PowerShell | 7.7.0 |
| Event log | `Microsoft-Windows-Windows Defender/Operational` |

This document separates the sequence of lab activities from the timestamps of Defender events retrieved during the investigation.

## 2. Investigation activity sequence

| Sequence | Activity | Result |
|---|---|---|
| 1 | Created the Lab 06 directory structure | `evidence`, `logs`, `analysis`, and `reports` created |
| 2 | Captured system information | Host, user, PowerShell version, and collection time recorded |
| 3 | Queried Defender protection status | `SxS Passive Mode` reported |
| 4 | Retrieved ASR preference properties | Rule IDs, actions, and ASR-only exclusions displayed blank |
| 5 | Generated initial ASR rule inventory | Blank row produced due to null-array handling |
| 6 | Inspected Defender exclusions | Two path exclusions displayed |
| 7 | Inspected Controlled Folder Access | Value `0`; additional folder and application properties blank |
| 8 | Verified Defender Operational log | Enabled; 3,291 records reported |
| 9 | Queried Event ID 1121 | No output displayed |
| 10 | Queried Event ID 1122 | No output displayed |
| 11 | Queried Event ID 1129 | No output displayed |
| 12 | Queried Event ID 5007 | Latest 50 records returned |
| 13 | Built consolidated timeline | Returned Event ID 5007 records combined |
| 14 | Generated evidence inventory | Files and sizes recorded |

The system information file recorded the collection time as:

`2026-12-08 07:31:11`

Individual execution timestamps for every preference and event query were not separately captured.

## 3. Defender protection-state observation

During collection, Defender reported:

| Property | Value |
|---|---|
| AMServiceEnabled | True |
| AMRunningMode | SxS Passive Mode |
| AntivirusEnabled | True |
| RealTimeProtectionEnabled | False |
| BehaviorMonitorEnabled | False |
| IoavProtectionEnabled | False |
| NISEnabled | False |
| IsTamperProtected | True |

This operating mode is relevant when interpreting the ASR configuration and event queries.

## 4. ASR configuration observation

The following preference properties displayed blank:

- `AttackSurfaceReductionRules_Ids`
- `AttackSurfaceReductionRules_Actions`
- `AttackSurfaceReductionOnlyExclusions`

No rule ID/action pairs were established.

The first inventory script generated an invalid blank row because null values were counted as one-element arrays. The resulting CSV was 72 bytes and must not be treated as a valid rule inventory.

A corrected validation is documented in `troubleshooting-notes.md`; it was not part of the original collection sequence.

## 5. Exclusion observations

The initial exclusion report displayed two path exclusions:

```text
C:\CompromisedWorkstationLab
C:\RansomwareDefenseLab
```

The raw ASR-specific exclusion property displayed blank.

The exclusion script did not correctly distinguish null values from populated arrays. As a result, the output does not conclusively validate every exclusion category.

## 6. Controlled Folder Access observation

The preference query returned:

```text
EnableControlledFolderAccess           : 0
ControlledFolderAccessProtectedFolders :
ControlledFolderAccessAllowedApplications :
```

Value `0` represents Disabled.

The additional protected-folder and allowed-application properties did not display configured entries.

## 7. Defender Event ID 5007 timeline

The query requested the latest 50 Event ID 5007 records.

The returned records covered:

- Earliest displayed event: `05-12-2026 11:17:44`
- Latest displayed event: `08-12-2026 06:21:45`

The records are summarized below in chronological groups.

### 05 December 2026

The returned records included:

- Repeated transitions of `UX Configuration\ToastOrSsoTrigger` between `0x0` and `0x1`.
- A change to `CoreService\WdConfigHash`.

### 06 December 2026

The returned records included:

- Further `ToastOrSsoTrigger` transitions.
- A `WdConfigHash` change.
- Removal of the recorded values for `Features\Controls\203`, `Features\Controls\282`, and `Features\Controls\381`.

### 07 December 2026

The returned records included:

- Repeated `ToastOrSsoTrigger` transitions.
- Changes to `WdConfigHash`.

### 08 December 2026

The returned records included:

| Time | Observation |
|---|---|
| 06:05:32 | `ToastOrSsoTrigger` changed from `0x1` to `0x0` |
| 06:12:53 | Four ECS kernel configuration entries were recorded with value `0x0`; the ECS ETag value also changed |
| 06:12:54 | `WdConfigHash` changed from `0x59C84646` to `0x3CAF7D00`; seven `Features\Controls` entries were recorded |
| 06:21:45 | `WdConfigHash` changed from `0x3CAF7D00` to `0x27CC5C7A` |

The seven `Features\Controls` entries recorded at 06:12:54 were:

| Entry | New value |
|---|---|
| `381` | `0x1` |
| `_40` | `0x0` |
| `_39` | `0x0` |
| `282` | `0x1` |
| `_37` | `0x0` |
| `203` | `0x1` |
| `_38` | `0x0` |

The four ECS entries were:

- `MpFc_Kernel_FailClosedLoopbackRenameSymlink`
- `MpFc_Kernel_AnchorRenameParentOfTarget`
- `MpFc_Kernel_CheckRenameLinkDestinationSymLink`
- `MpFc_Kernel_SwapLoopbackRenameParentOfTarget`

The event messages establish that these configuration values were recorded as changed. They do not establish that the numeric control entries correspond to ASR rule GUIDs.

## 8. ASR event-query results

| Event category | Event ID | Collection result |
|---|---:|---|
| ASR block | 1121 | No output displayed; file 0 bytes |
| ASR audit | 1122 | No output displayed; file 0 bytes |
| Warn-mode user override | 1129 | No output displayed; file 0 bytes |
| Defender configuration change | 5007 | Latest 50 records returned |

The 1121, 1122, and 1129 queries used `-ErrorAction SilentlyContinue`. Unsuppressed diagnostic validation remains necessary before treating the empty outputs as definitive no-match results.

## 9. Evidence inventory

The inventory reported:

| File | Size |
|---|---:|
| `system-information.txt` | 105 bytes |
| `defender-protection-status.txt` | 422 bytes |
| `asr-preference-raw.txt` | 127 bytes |
| `asr-rule-inventory.csv` | 72 bytes |
| `defender-and-asr-exclusions.txt` | 129 bytes |
| `controlled-folder-access-status.txt` | 143 bytes |
| `defender-event-log-status.txt` | 106 bytes |
| `asr-block-events-1121.txt` | 0 bytes |
| `asr-audit-events-1122.txt` | 0 bytes |
| `asr-warn-override-events-1129.txt` | 0 bytes |
| `defender-configuration-events-5007.txt` | 21,284 bytes |
| `asr-event-timeline.txt` | 24,084 bytes |

The inventory was exported to:

`reports/evidence-inventory.csv`

The 72-byte ASR CSV is an invalid blank-row artifact, not a valid rule inventory.

## 10. Timeline interpretation

The investigation established that Defender was operating in `SxS Passive Mode` and that the queried ASR rule properties displayed no values.

Two path exclusions were displayed. Controlled Folder Access reported value `0`, which represents Disabled.

The ASR block, audit, and Warn-mode override queries displayed no results. Because error suppression was used, diagnostic validation remains necessary.

The latest 50 Event ID 5007 records documented several Defender configuration changes. Their internal control values were not mapped to ASR rules.

The available timeline does not establish an ASR block, audit event, Warn override, or malicious configuration change.

## 11. Timeline evidence

```text
evidence/
├── system-information.txt
├── defender-protection-status.txt
├── asr-preference-raw.txt
├── asr-rule-inventory.csv
├── defender-and-asr-exclusions.txt
├── controlled-folder-access-status.txt
└── defender-event-log-status.txt

logs/
├── asr-block-events-1121.txt
├── asr-audit-events-1122.txt
├── asr-warn-override-events-1129.txt
└── defender-configuration-events-5007.txt

analysis/
└── asr-event-timeline.txt

reports/
└── evidence-inventory.csv
```

The event timestamps above come from Defender event records. The activity sequence records the order in which the lab commands were executed, not separately measured execution times.
