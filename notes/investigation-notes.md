
# Lab 06 – Investigation Notes

## 1. Investigation details

| Field | Details |
|---|---|
| Lab | Lab 06 – Microsoft Defender ASR Rules and Event Investigation |
| Date | 08 December 2026 |
| Hostname | `DESKTOP-9MMM37V` |
| Username | `Dell` |
| PowerShell | 7.7.0 |
| Event log | `Microsoft-Windows-Windows Defender/Operational` |
| Collection approach | Read-only PowerShell investigation |

The objective was to inspect Defender ASR preferences, exclusions, Controlled Folder Access settings, and ASR-related event telemetry.

No Defender security configuration was modified.

## 2. System information

The system information was collected and saved to:

`evidence/system-information.txt`

Observed values:

```text
Hostname: DESKTOP-9MMM37V
Username: Dell
PowerShell Version: 7.7.0
Collection Time: 2026-12-08 07:31:11
```

## 3. Defender protection status

The protection status was retrieved using:

```powershell
Get-MpComputerStatus |
    Select-Object `
        AMServiceEnabled,
        AMRunningMode,
        AntivirusEnabled,
        RealTimeProtectionEnabled,
        BehaviorMonitorEnabled,
        IoavProtectionEnabled,
        NISEnabled,
        IsTamperProtected,
        AntivirusSignatureVersion,
        AntivirusSignatureLastUpdated |
    Format-List
```

### Observed results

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
| AntivirusSignatureVersion | 1.463.656.0 |
| AntivirusSignatureLastUpdated | 07-12-2026 21:32:10 |

Evidence file:

`evidence/defender-protection-status.txt`

### Interpretation

Defender reported `SxS Passive Mode`.

Although `AMServiceEnabled` and `AntivirusEnabled` were `True`, several protection properties were `False`, including real-time protection.

The service and antivirus status properties must not be interpreted as proof that all Defender protection components were actively enforcing security controls.

This operating mode is a limitation when interpreting the ASR configuration and event results.

## 4. ASR preference inspection

The following properties were queried using `Get-MpPreference`:

```powershell
$Preference = Get-MpPreference

$Preference |
    Select-Object `
        AttackSurfaceReductionRules_Ids,
        AttackSurfaceReductionRules_Actions,
        AttackSurfaceReductionOnlyExclusions |
    Format-List
```

### Observed result

```text
AttackSurfaceReductionRules_Ids      :
AttackSurfaceReductionRules_Actions  :
AttackSurfaceReductionOnlyExclusions :
```

Evidence file:

`evidence/asr-preference-raw.txt`

### Interpretation

The three queried properties displayed no values.

The collection therefore did not establish any ASR rule GUID/action pairs or any values in the ASR-specific exclusions property.

This is a finding about the returned Defender preference properties. It does not independently establish the absence of every possible policy or management configuration.

## 5. ASR rule inventory – data quality issue

The initial inventory script used:

```powershell
$RuleIds = @($Preference.AttackSurfaceReductionRules_Ids)
$RuleActions = @($Preference.AttackSurfaceReductionRules_Actions)
```

When the properties were empty, the array wrapping caused null values to be treated as one-element arrays.

The script consequently created this type of record:

```text
RuleGUID:    
ActionValue:
ActionMode:  Unknown or unrecognized
```

The exported file was:

`evidence/asr-rule-inventory.csv`

Its reported size was 72 bytes.

### Interpretation

The CSV is not evidence of a configured ASR rule. It contains a blank rule/action record caused by the script's null-handling logic.

The file should be retained as an initial collection artifact but excluded from the validated rule inventory.

A corrected validation script is documented in `troubleshooting-notes.md`. It was not part of the original collection and should be run before claiming that a validated rule inventory was produced.

## 6. Defender and ASR exclusions

The following properties were inspected:

- `ExclusionPath`
- `ExclusionExtension`
- `ExclusionProcess`
- `ExclusionIpAddress`
- `AttackSurfaceReductionOnlyExclusions`

The displayed table contained two path exclusions:

```text
C:\CompromisedWorkstationLab
C:\RansomwareDefenseLab
```

Evidence file:

`evidence/defender-and-asr-exclusions.txt`

### Interpretation

Two `ExclusionPath` values were returned and displayed.

The raw ASR-specific exclusion property displayed blank.

However, the exclusion-report script also had a null-handling limitation. It wrapped empty properties in `@(...)`, which could create a one-element array containing null. The script then skipped that null value without writing the intended "No values returned" entry.

Therefore:

- The two displayed path exclusions are confirmed observations.
- The raw ASR-specific property displayed blank.
- The table output does not conclusively validate the absence of values in every other exclusion category.

The names of the two paths do not establish their purpose, ownership, or maliciousness.

## 7. Controlled Folder Access

The following properties were queried:

```powershell
Get-MpPreference |
    Select-Object `
        EnableControlledFolderAccess,
        ControlledFolderAccessProtectedFolders,
        ControlledFolderAccessAllowedApplications |
    Format-List
```

### Observed results

| Property | Value |
|---|---|
| EnableControlledFolderAccess | 0 |
| ControlledFolderAccessProtectedFolders | Blank |
| ControlledFolderAccessAllowedApplications | Blank |

Evidence file:

`evidence/controlled-folder-access-status.txt`

### Interpretation

Microsoft documents value `0` as Disabled for Controlled Folder Access.

The configured additional protected-folder and allowed-application properties displayed no values.

This does not imply that Windows has no default protected folders. The preference properties examined here concern configured folder and application entries.

## 8. Defender Operational event log

The log was checked using:

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Windows Defender/Operational" |
    Select-Object LogName, IsEnabled, RecordCount
```

Observed results:

| Property | Value |
|---|---|
| LogName | Microsoft-Windows-Windows Defender/Operational |
| IsEnabled | True |
| RecordCount | 3291 |

Evidence file:

`evidence/defender-event-log-status.txt`

The log was enabled and reported 3,291 records at the time of inspection.

This is the log's reported record count, not the number of ASR events.

## 9. ASR Event ID 1121 – Block events

Query:

```powershell
$BlockEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1121
} -MaxEvents 50 -ErrorAction SilentlyContinue
```

No event records were displayed.

Evidence file:

`logs/asr-block-events-1121.txt`

File size from the evidence inventory: `0 bytes`.

### Interpretation

No Event ID 1121 records were displayed by the query.

The empty file is consistent with no objects being passed to `Out-File`, but the command used `-ErrorAction SilentlyContinue`. A separate diagnostic query without error suppression is required to distinguish a no-match result from a suppressed query error.

## 10. ASR Event ID 1122 – Audit events

Query:

```powershell
$AuditEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1122
} -MaxEvents 50 -ErrorAction SilentlyContinue
```

No event records were displayed.

Evidence file:

`logs/asr-audit-events-1122.txt`

File size from the evidence inventory: `0 bytes`.

### Interpretation

No Event ID 1122 records were displayed by the query.

The available collection does not establish an ASR audit event. The result should be confirmed with a diagnostic query before treating it as a definitive no-match result.

## 11. ASR Event ID 1129 – Warn-mode override events

Query:

```powershell
$WarnEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Windows Defender/Operational"
    Id      = 1129
} -MaxEvents 50 -ErrorAction SilentlyContinue
```

No event records were displayed.

Evidence file:

`logs/asr-warn-override-events-1129.txt`

File size from the evidence inventory: `0 bytes`.

### Interpretation

No Event ID 1129 records were displayed by the query.

The configuration collection did not establish any ASR Warn-mode rule either. Therefore, there is no evidence in this collection of a Warn-mode override.

## 12. Event ID 5007 – Defender configuration changes

The latest 50 Event ID 5007 records were queried.

The returned records covered:

`05-12-2026 11:17:44` to `08-12-2026 06:21:45`

Evidence file:

`logs/defender-configuration-events-5007.txt`

The returned events included changes involving:

```text
HKLM\SOFTWARE\Microsoft\Windows Defender\UX Configuration\ToastOrSsoTrigger

HKLM\SOFTWARE\Microsoft\Windows Defender\CoreService\WdConfigHash

HKLM\SOFTWARE\Microsoft\Windows Defender\Features\EcsConfigs

HKLM\SOFTWARE\Microsoft\Windows Defender\Features\Controls
```

### Specific observations

The `ToastOrSsoTrigger` value repeatedly changed between `0x0` and `0x1`.

The `WdConfigHash` value changed several times.

The ECS configuration records included changes to the ETag and several `MpFc_Kernel_*` entries.

The `Features\Controls` records included entries such as:

- `203`
- `282`
- `381`
- `_37`
- `_38`
- `_39`
- `_40`

The returned events included removals of some numeric control entries on 06 December and new entries on 08 December.

### Interpretation

Event ID 5007 establishes that Defender recorded configuration changes.

The available output does not establish that the numeric entries correspond to ASR rule GUIDs. No mapping between these internal control names and specific ASR rules was established.

The messages also do not identify the process or user responsible for each change.

These records should be preserved as Defender configuration-change telemetry, not automatically classified as ASR changes or malicious tampering.

## 13. Consolidated timeline

The following collections were combined:

- Event ID 1121.
- Event ID 1122.
- Event ID 1129.
- Event ID 5007.

No records were displayed for the three ASR event categories. The consolidated timeline therefore contained the returned Event ID 5007 records.

Evidence file:

`analysis/asr-event-timeline.txt`

Reported file size: `24,084 bytes`.

This timeline is a combined view of selected Defender event categories, not a complete endpoint activity timeline.

## 14. Evidence inventory

The evidence inventory reported the following file statuses:

| File | Status | Size |
|---|---|---:|
| `system-information.txt` | Present | 105 bytes |
| `defender-protection-status.txt` | Present | 422 bytes |
| `asr-preference-raw.txt` | Present | 127 bytes |
| `asr-rule-inventory.csv` | Present, invalid blank row | 72 bytes |
| `defender-and-asr-exclusions.txt` | Present | 129 bytes |
| `controlled-folder-access-status.txt` | Present | 143 bytes |
| `defender-event-log-status.txt` | Present | 106 bytes |
| `asr-block-events-1121.txt` | Present, empty | 0 bytes |
| `asr-audit-events-1122.txt` | Present, empty | 0 bytes |
| `asr-warn-override-events-1129.txt` | Present, empty | 0 bytes |
| `defender-configuration-events-5007.txt` | Present | 21,284 bytes |
| `asr-event-timeline.txt` | Present | 24,084 bytes |

The inventory was exported to:

`reports/evidence-inventory.csv`

PowerShell also displayed a warning that `-NoTypeInformation` is obsolete. In PowerShell 7.7.0, the parameter has no effect and is not a collection failure.

## 15. Findings classification

### Confirmed observations

- Defender reported `SxS Passive Mode`.
- Real-time protection and several other protection properties were `False`.
- Tamper protection was `True`.
- The queried ASR rule ID and action properties displayed no values.
- The initial inventory CSV contained a blank row caused by a script null-handling issue.
- Two Defender path exclusions were displayed.
- The raw ASR-specific exclusion property displayed blank.
- Controlled Folder Access reported value `0`.
- The Defender Operational log was enabled and reported 3,291 records.
- The ASR event queries displayed no output.
- The latest 50 Event ID 5007 records documented Defender configuration changes.

### Not established

- Any configured ASR rule ID/action pair.
- Active ASR enforcement on the endpoint.
- Any ASR block event.
- Any ASR audit event.
- Any Warn-mode override event.
- The absence of every possible exclusion category.
- A mapping between internal `Features\Controls` entries and ASR rule GUIDs.
- The user or process responsible for the Event ID 5007 changes.
- Malicious configuration tampering or endpoint compromise.

## 16. Investigation conclusion

The investigation successfully inspected Defender's reported protection state, ASR preference properties, exclusion information, Controlled Folder Access configuration, and selected event records.

The queried ASR rule properties displayed no values. The initial inventory script incorrectly generated a blank row, so a corrected validation is required before treating the rule inventory as complete.

Two path exclusions were displayed, while the raw ASR-only exclusion property was blank. The exclusion-report script also requires null-handling correction before making definitive statements about every exclusion category.

No output was displayed for ASR Event IDs 1121, 1122, and 1129. The latest 50 Event ID 5007 records contained several Defender configuration changes, but the evidence does not map their internal control entries to specific ASR rules.

The endpoint's passive operating mode and disabled real-time protection properties limit what can be concluded about active enforcement.

The correct conclusion is that the lab collected useful configuration and event telemetry, while leaving several configuration and query-validation questions unresolved.
