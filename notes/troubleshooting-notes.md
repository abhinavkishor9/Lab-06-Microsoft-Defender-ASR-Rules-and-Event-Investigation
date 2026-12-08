
# Lab 06 – Troubleshooting Notes

## 1. Overview

This document records the collection issues and interpretation limits encountered during the Microsoft Defender ASR investigation.

The most important issue was PowerShell null handling when empty ASR preference properties were wrapped in arrays. The same pattern also affected the exclusion-report script.

## 2. Empty ASR rule properties

### Observation

The following properties displayed blank:

```text
AttackSurfaceReductionRules_Ids
AttackSurfaceReductionRules_Actions
AttackSurfaceReductionOnlyExclusions
```

### Interpretation

No ASR rule IDs or corresponding action values were returned by these preference properties during collection.

Do not assume that a blank property represents a rule configured as Disabled or Not Configured. It means that the queried property did not display a value.

Also distinguish the returned preferences from other possible management sources, such as Group Policy or mobile device management.

## 3. PowerShell null-array handling issue

### Observation

The initial script used:

```powershell
$RuleIds = @($Preference.AttackSurfaceReductionRules_Ids)
$RuleActions = @($Preference.AttackSurfaceReductionRules_Actions)
```

When a property is `$null`, wrapping it with `@(...)` can produce a one-element array containing `$null`.

Consequently, the script calculated a rule count of one and created a record containing:

```text
RuleGUID:
ActionValue:
ActionMode: Unknown or unrecognized
```

The resulting CSV was 72 bytes.

### Interpretation

The CSV is an invalid inventory artifact. It does not establish that an ASR rule was configured.

### Corrected read-only validation

Run the following script to filter out null and blank values before counting entries:

```powershell
$BasePath = "C:\EPP-EDR-Labs\Lab06"

$Preference = Get-MpPreference

$RuleIds = @(
    $Preference.AttackSurfaceReductionRules_Ids |
        Where-Object {
            $null -ne $_ -and "$_".Trim().Length -gt 0
        }
)

$RuleActions = @(
    $Preference.AttackSurfaceReductionRules_Actions |
        Where-Object {
            $null -ne $_ -and "$_".Trim().Length -gt 0
        }
)

Write-Host "ASR rule ID count: $($RuleIds.Count)"
Write-Host "ASR action count:  $($RuleActions.Count)"

if ($RuleIds.Count -eq 0 -and $RuleActions.Count -eq 0) {

    $Message = @"
No ASR rule IDs or action values were returned by the queried
Get-MpPreference properties during this validation.

No rule/action inventory could be produced from these properties.
"@

    $Message |
        Out-File "$BasePath\evidence\asr-rule-inventory-validated.txt"

    Write-Host $Message
}
elseif ($RuleIds.Count -ne $RuleActions.Count) {

    $Message = @"
ASR rule ID and action counts do not match.

Rule ID count: $($RuleIds.Count)
Action count:  $($RuleActions.Count)

A complete paired inventory was not generated.
Review the raw preference output and applicable management policy.
"@

    $Message |
        Out-File "$BasePath\evidence\asr-rule-inventory-validation-warning.txt"

    Write-Warning $Message
}
else {

    $RuleInventory = for ($i = 0; $i -lt $RuleIds.Count; $i++) {

        $ActionValue = [string]$RuleActions[$i]

        $ActionName = switch ($ActionValue) {
            "0" { "Disabled" }
            "1" { "Block" }
            "2" { "Audit" }
            "5" { "Not Configured" }
            "6" { "Warn" }
            default { "Unknown or unrecognized" }
        }

        [PSCustomObject]@{
            RuleGUID    = [string]$RuleIds[$i]
            ActionValue = $ActionValue
            ActionMode  = $ActionName
        }
    }

    $RuleInventory |
        Export-Csv "$BasePath\evidence\asr-rule-inventory-validated.csv"

    $RuleInventory |
        Format-Table -AutoSize
}
```

This script only reads Defender preferences and writes a validation report. It does not modify ASR configuration.

If no entries are returned, the validated text file records that outcome without creating a blank CSV row.

### ASR action values

Microsoft documents these values:

| Value | Meaning |
|---:|---|
| `0` | Disabled / Off |
| `1` | Block |
| `2` | Audit |
| `5` | Not Configured |
| `6` | Warn |

The values must be interpreted as action modes only when they are actually associated with a returned rule ID.

Reference: [Configure ASR Rules and Exclusions](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure)

## 4. Exclusion-report null-handling issue

### Observation

The original script used:

```powershell
$Values = @($Preference.$Property)
```

When an exclusion property was null, the array could contain one null item. The script entered its non-empty branch, skipped the null value, and did not print the intended "No values returned" entry.

The displayed table contained only:

```text
ExclusionPath C:\CompromisedWorkstationLab
ExclusionPath C:\RansomwareDefenseLab
```

### Interpretation

The two path exclusions were displayed, but the output does not conclusively establish the absence of values in every other category.

### Corrected read-only exclusion validation

Run:

```powershell
$BasePath = "C:\EPP-EDR-Labs\Lab06"

$Preference = Get-MpPreference

$ExclusionProperties = @(
    "ExclusionPath",
    "ExclusionExtension",
    "ExclusionProcess",
    "ExclusionIpAddress",
    "AttackSurfaceReductionOnlyExclusions"
)

$ExclusionReport = foreach ($Property in $ExclusionProperties) {

    $Values = @(
        $Preference.$Property |
            Where-Object {
                $null -ne $_ -and "$_".Trim().Length -gt 0
            }
    )

    if ($Values.Count -gt 0) {

        foreach ($Value in $Values) {

            [PSCustomObject]@{
                ExclusionType = $Property
                Value         = [string]$Value
                Result        = "Value returned"
            }
        }
    }
    else {

        [PSCustomObject]@{
            ExclusionType = $Property
            Value         = ""
            Result        = "No values returned"
        }
    }
}

$ExclusionReport |
    Format-Table -Wrap -AutoSize

$ExclusionReport |
    Export-Csv "$BasePath\evidence\defender-and-asr-exclusions-validated.csv"
```

This checks the returned values for each property independently and records an explicit no-value result when appropriate.

It does not establish the purpose or authorization of any exclusion.

## 5. Empty ASR event files

### Observation

The following files were present but had a size of zero bytes:

```text
asr-block-events-1121.txt
asr-audit-events-1122.txt
asr-warn-override-events-1129.txt
```

### Interpretation

No event objects were displayed by the original queries.

However, the commands used `-ErrorAction SilentlyContinue`, which can suppress non-terminating errors. A zero-byte output file alone does not distinguish a genuine no-match result from a suppressed query error.

### Diagnostic event query

Run the following read-only diagnostic:

```powershell
$BasePath = "C:\EPP-EDR-Labs\Lab06"

$EventLog = "Microsoft-Windows-Windows Defender/Operational"

$EventIDs = 1121, 1122, 1129

$EventCheck = foreach ($EventID in $EventIDs) {

    try {

        $Events = @(
            Get-WinEvent -FilterHashtable @{
                LogName = $EventLog
                Id      = $EventID
            } -MaxEvents 50 -ErrorAction Stop
        )

        if ($Events.Count -gt 0) {

            [PSCustomObject]@{
                EventID = $EventID
                Status  = "Records returned"
                Count   = $Events.Count
                Details = "Matching event records retrieved"
            }
        }
        else {

            [PSCustomObject]@{
                EventID = $EventID
                Status  = "No matching records"
                Count   = 0
                Details = "Query completed without returning records"
            }
        }
    }
    catch {

        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {

            [PSCustomObject]@{
                EventID = $EventID
                Status  = "No matching records"
                Count   = 0
                Details = $_.Exception.Message
            }
        }
        else {

            [PSCustomObject]@{
                EventID = $EventID
                Status  = "Query error"
                Count   = $null
                Details = $_.Exception.Message
            }
        }
    }
}

$EventCheck |
    Format-Table -Wrap -AutoSize

$EventCheck |
    Export-Csv "$BasePath\analysis\asr-event-query-validation.csv"
```

This diagnostic distinguishes a no-match result from other query errors. Review the exact exception if a query fails.

## 6. Understanding Event ID 5007

### Observation

The latest 50 Event ID 5007 records included changes to:

- `ToastOrSsoTrigger`
- `WdConfigHash`
- `Features\EcsConfigs`
- `Features\Controls`

### Interpretation

Event ID 5007 records Defender configuration changes.

The presence of entries beneath `Features\Controls` does not automatically mean that ASR rules were modified. The numeric control names were not mapped to ASR rule GUIDs during this investigation.

### Investigation guidance

Preserve:

- Full event message.
- Event timestamp.
- Registry path.
- Old value.
- New value.
- Supporting process or account telemetry, when available.

Do not classify an event as malicious solely because its configuration name is unfamiliar or its value is hexadecimal.

## 7. Controlled Folder Access interpretation

### Observation

The preference query returned:

```text
EnableControlledFolderAccess : 0
```

### Interpretation

Microsoft documents `0` as Disabled for Controlled Folder Access.

The additional protected-folder and allowed-application properties displayed blank.

Do not confuse Controlled Folder Access with ASR rules. It is a separate Defender capability.

Microsoft also documents that default system folders can be protected automatically when the feature is enabled; an empty additional-folder property does not establish that no default folders exist.

Reference: [Configure Controlled Folder Access](https://learn.microsoft.com/en-us/defender-endpoint/enable-controlled-folders)

## 8. PowerShell Export-Csv warning

### Observation

PowerShell displayed:

```text
WARNING: Parameter 'NoTypeInformation' is obsolete.
```

### Interpretation

In the PowerShell 7.7.0 environment, `-NoTypeInformation` is obsolete and has no effect. The CSV export command still completed.

For subsequent exports, use:

```powershell
$Data |
    Export-Csv "C:\Path\report.csv"
```

This warning is not evidence of a Defender or event-log failure.

## 9. Troubleshooting principles

- Filter null and blank values before counting PowerShell arrays.
- Do not treat a blank CSV row as an ASR configuration entry.
- Validate each exclusion category independently.
- Distinguish an empty event result from a suppressed query error.
- Preserve full Event ID 5007 messages.
- Do not equate internal `Features\Controls` values with ASR rules without evidence.
- Preserve the endpoint's actual protection mode as investigation context.
- Do not change security settings to generate events for the lab.

## 10. Lab outcome

The collection produced Defender protection-state information, two displayed path exclusions, Controlled Folder Access preferences, and Defender configuration-change events.

The ASR rule inventory and exclusion report require corrected null-handling validation. The ASR event queries also require unsuppressed diagnostic validation before their empty results can be treated as confirmed no-match results.

No security configuration was modified during troubleshooting.
