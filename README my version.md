# Lab-06-Microsoft-Defender-ASR-Rules-and-Event-Investigation
## Overview
### 1. Introduction

Attack Surface Reduction (ASR) is a Microsoft Defender security capability designed to reduce the ways attackers can abuse applications, scripts, and legitimate operating-system processes.

Many attacks do not require an attacker to introduce an entirely new executable. Instead, attackers may abuse applications already installed on an endpoint.

Examples include:

- Abusing Office applications to launch suspicious child processes.
- Using scripts to execute obfuscated or potentially malicious commands.
- Exploiting legitimate system utilities for malicious purposes.
- Attempting to inject code into other processes.
- Executing suspicious downloaded content.

ASR rules help restrict selected behaviours associated with these attack techniques.

### 2. Why ASR is important

Traditional antivirus protection often focuses on identifying malicious files and known threats.

ASR adds another layer by evaluating certain behaviours that applications and processes attempt to perform.

For example, an Office document might attempt to launch a command interpreter.

The application itself may be legitimate, but the behaviour could be risky depending on the context.

ASR provides rules that can audit or restrict selected behaviours.

### 3. Understanding ASR rule configuration

Each ASR rule is identified by a unique GUID.

A rule GUID identifies the specific behaviour the rule is designed to control. Its associated action value identifies the configured enforcement mode.

Microsoft documents these action values:

| Value | Mode | Meaning |
|---:|---|---|
| `0` | Disabled / Off | The rule is disabled |
| `1` | Block | The rule blocks matching activity |
| `2` | Audit | The rule records activity without blocking it |
| `5` | Not Configured | The rule is not explicitly enabled |
| `6` | Warn | The rule blocks by default but allows a temporary user override |

Not Configured is functionally equivalent to Off for the rule, but it is represented separately to avoid certain policy conflicts.

Warn mode allows a user to bypass the block through the warning notification for a limited period, where supported.

**Important:** An action value must be associated with the correct rule GUID. A number without its corresponding rule identifier is not enough to identify which behaviour is being controlled.

### 4. ASR enforcement modes

#### Block mode

The rule prevents activity that matches its conditions.

For example, an application attempting a restricted behaviour may be blocked.

Relevant event:

`Event ID 1121`

#### Audit mode

The rule evaluates the activity and records behaviour that would have been blocked if the rule were in Block mode.

The activity is not blocked by the rule.

Relevant event:

`Event ID 1122`

Audit mode is useful for assessing how a rule might affect legitimate applications before enabling enforcement.

#### Warn mode

The rule operates similarly to Block mode, but the user can temporarily override the warning for supported rules and Windows versions.

Relevant event:

`Event ID 1129`

#### Disabled and Not Configured

These are not enforcement modes.

A Disabled rule is explicitly turned off. A Not Configured rule has no explicit enabled configuration.

A blank preference property must not be interpreted automatically as a rule configured with action value `0` or `5`.

### 5. ASR rule identification

ASR rules use GUIDs rather than friendly names in the Defender preference properties.

For example, the GUID identifies the rule, while the action property identifies whether that rule is configured for Block, Audit, Warn, or another supported state.

An analyst should map each returned GUID to Microsoft's official ASR rule reference.

The correct inventory should include:

- Rule GUID.
- Friendly rule name.
- Configured action value.
- Interpreted action mode.
- Any relevant exclusion information.

Do not invent a rule name when the GUID is missing or unknown.

### 6. ASR exclusions

An exclusion allows specified files, folders, or resources to be excluded from ASR rule evaluation.

There are two important categories to distinguish.

#### Standard Defender antivirus exclusions

These include:

- Exclusion paths.
- Exclusion extensions.
- Exclusion processes.
- Exclusion IP addresses.

These affect Microsoft Defender Antivirus scanning and detection behaviour according to the exclusion type.

#### ASR-specific exclusions

The preference property:

`AttackSurfaceReductionOnlyExclusions`

contains files or paths excluded specifically from ASR rules.

An ASR-specific exclusion should not be confused with a standard antivirus exclusion.

Exclusions require careful investigation because an unnecessary or unauthorized exclusion can reduce security coverage.

However, an unfamiliar path alone does not establish malicious intent.

### 7. Controlled Folder Access

Controlled Folder Access (CFA) is another Microsoft Defender protection capability.

It is designed to help protect files in protected folders against unauthorized changes by untrusted applications.

CFA can operate in several modes:

| Value | Mode |
|---:|---|
| `0` | Disabled |
| `1` | Enabled / Block |
| `2` | Audit |
| `3` | Block disk modification only |
| `4` | Audit disk modification only |

CFA is related to endpoint attack-surface protection, but it is not an ASR rule.

Its configuration should be investigated separately.

Relevant Defender Operational events include:

- Event ID 1123 – Controlled Folder Access block.
- Event ID 1124 – Controlled Folder Access audit.

### 8. Investigating ASR event telemetry

Microsoft Defender records ASR activity in:

```text
Microsoft-Windows-Windows Defender/Operational
```

The main ASR event categories examined in this lab are:

| Event ID | Description |
|---:|---|
| 1121 | An ASR rule fired in Block mode |
| 1122 | An ASR rule fired in Audit mode |
| 1129 | User overrode a block in Warn mode |
| 5007 | Defender configuration changed |

These events support investigation of the rule activity and configuration history.

#### Event ID 1121 – Block

This event indicates that an ASR rule blocked an activity.

The analyst should identify the rule, process, affected resource, timestamp, and surrounding activity.

A blocked activity does not automatically establish that the application or file was malicious.

#### Event ID 1122 – Audit

This event indicates that an ASR rule recorded activity in Audit mode.

The activity was not blocked by the rule.

Audit events help identify possible business or application impact before enforcement.

#### Event ID 1129 – Warn override

This event indicates that a user overrode a Warn-mode block.

The analyst should determine which rule and activity were involved and whether the override was authorized.

#### Event ID 5007 – Configuration change

This event records a Defender configuration change.

The event should be examined for:

- Configuration path.
- Old value.
- New value.
- Timestamp.
- Supporting process or account telemetry.

Event ID 5007 is a general Defender configuration-change event. It does not automatically represent an ASR rule change.

### 9. PowerShell investigation

The primary command used to retrieve Defender preferences is:

```powershell
Get-MpPreference
```

ASR configuration can be inspected through:

```powershell
$Preference = Get-MpPreference

$Preference |
    Select-Object `
        AttackSurfaceReductionRules_Ids,
        AttackSurfaceReductionRules_Actions,
        AttackSurfaceReductionOnlyExclusions |
    Format-List
```

The ASR rule IDs and action values should be paired by their respective positions.

Microsoft also documents a concise inventory command:

```powershell
$p = Get-MpPreference

0..([math]::Min(
    $p.AttackSurfaceReductionRules_Ids.Count,
    $p.AttackSurfaceReductionRules_Actions.Count
) - 1) |
    ForEach-Object {
        [PSCustomObject]@{
            Id     = $p.AttackSurfaceReductionRules_Ids[$_]
            Action = $p.AttackSurfaceReductionRules_Actions[$_]
        }
    } |
    Format-Table -AutoSize
```

When implementing an inventory script, check whether either collection is empty before constructing its index range. This avoids creating misleading blank entries.

### 10. Passive mode and ASR interpretation

The Lab 06 endpoint reported:

```text
AMRunningMode                 : SxS Passive Mode
RealTimeProtectionEnabled     : False
BehaviorMonitorEnabled        : False
IoavProtectionEnabled         : False
NISEnabled                    : False
```

This is important investigation context.

A preference query can return configuration information without proving that a security feature is actively enforcing protection.

The analyst should not conclude that ASR is actively blocking threats merely because the endpoint exposes Defender configuration properties.

Similarly, a lack of ASR events does not establish that active ASR protection inspected and prevented every relevant activity.

### 11. Evidence versus interpretation

| Observation | Appropriate conclusion |
|---|---|
| ASR GUID returned with action `1` | The rule is configured for Block mode in the returned preference |
| ASR GUID returned with action `2` | The rule is configured for Audit mode |
| ASR GUID returned with action `6` | The rule is configured for Warn mode |
| ASR preference property is blank | No values were displayed by that property query |
| Event ID 1121 returned | An ASR block event was recorded |
| Event ID 1122 returned | An ASR audit event was recorded |
| Event ID 1129 returned | A Warn-mode override event was recorded |
| Event ID 5007 returned | A Defender configuration change was recorded |
| Event ID 5007 contains an internal control name | A configuration entry changed; its meaning requires validation |
| No event returned | The query did not return a matching record |

### 12. Key takeaways

- ASR reduces exposure to selected risky application and process behaviours.
- Each ASR rule is identified by a GUID.
- Action values determine whether a rule is disabled, blocking, auditing, not configured, or in Warn mode.
- Audit and Block modes have different security effects.
- Standard antivirus exclusions and ASR-specific exclusions are separate.
- Controlled Folder Access is a separate protection feature and should not be classified as an ASR rule.
- Event ID 5007 is a general Defender configuration-change event.
- Empty PowerShell output must be interpreted carefully.
- Null-array handling can produce misleading inventory records.
- An analyst must distinguish configured preferences from demonstrated enforcement.

### 13. Lab conclusion

ASR investigation combines configuration review, exclusion analysis, event inspection, and contextual interpretation.

The objective is not simply to find a rule GUID or an event ID. The analyst must determine what was configured, what activity was recorded, which enforcement mode applied, and whether the available endpoint telemetry supports a conclusion.

The Lab 06 collection demonstrated these investigation steps while highlighting the importance of validating empty configuration properties and avoiding false findings caused by PowerShell null handling.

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

## Lab Objectives

### Primary objective

Develop practical skills in inspecting Microsoft Defender Attack Surface Reduction configuration, understanding its enforcement modes, reviewing relevant exclusions, and investigating ASR-related event telemetry.

### Technical objectives

By completing this lab, the learner should be able to:

1. **Understand ASR fundamentals**
   - Explain why Attack Surface Reduction is used.
   - Recognize how attackers may abuse legitimate applications and processes.
   - Understand how ASR rules restrict selected behaviours.

2. **Inspect Defender ASR configuration**
   - Retrieve Defender preferences using `Get-MpPreference`.
   - Identify the ASR rule ID and action properties.
   - Understand why rule GUIDs and their corresponding action values must be paired.
   - Recognize the difference between an empty preference property and an explicitly configured rule.

3. **Understand ASR action modes**
   - Differentiate Disabled, Block, Audit, Not Configured, and Warn.
   - Interpret the associated action values.
   - Explain the operational difference between Audit and Block.
   - Understand the purpose of a Warn-mode override.

4. **Investigate Defender exclusions**
   - Inspect standard antivirus exclusions.
   - Inspect ASR-specific exclusions.
   - Distinguish antivirus exclusions from ASR exclusions.
   - Identify why unfamiliar exclusion paths require contextual validation.

5. **Inspect Controlled Folder Access**
   - Retrieve the `EnableControlledFolderAccess` preference.
   - Interpret its mode value.
   - Examine configured additional protected folders and allowed applications.
   - Distinguish CFA from ASR rule configuration.

6. **Investigate ASR event telemetry**
   - Query Event ID 1121 for Block-mode activity.
   - Query Event ID 1122 for Audit-mode activity.
   - Query Event ID 1129 for Warn-mode overrides.
   - Query Event ID 5007 for Defender configuration changes.

7. **Build an event timeline**
   - Combine selected Defender event categories.
   - Preserve event timestamps and complete messages.
   - Recognize the limitations of a timeline containing only selected event types.

8. **Improve PowerShell evidence collection**
   - Handle `$null` and empty arrays correctly.
   - Avoid blank rule records in exported CSV files.
   - Distinguish empty results from suppressed query errors.
   - Produce explicit validation results for each exclusion category.

### Analytical objectives

The learner should be able to answer these investigation questions:

- Which ASR rule identifiers were returned by Defender preferences?
- What action mode was associated with each returned rule?
- Were any ASR-specific exclusions displayed?
- Which standard Defender exclusions were returned?
- What Controlled Folder Access mode was reported?
- Were any Block, Audit, or Warn-mode override events returned?
- What Defender configuration changes were recorded?
- Can the available evidence associate any configuration change with a specific ASR rule?
- What limitations affect confidence in the findings?

### Evidence-handling objectives

Maintain the following standards:

- Preserve the raw preference output.
- Do not interpret a blank CSV row as a configured rule.
- Do not treat a missing table entry as proof that a configuration category is empty when the collection script mishandles null values.
- Do not suppress diagnostic errors when validating a no-result query.
- Preserve full Event ID 5007 messages.
- Do not map undocumented internal control identifiers to ASR rules without evidence.

### Expected learning outcome

On completing the lab, the learner should be able to conduct a structured, read-only ASR configuration and event investigation, explain the differences between ASR enforcement modes, validate exclusion data, and produce an evidence-based report that clearly identifies both confirmed observations and unresolved questions.


## Lab Scenario

### Scenario: Reviewing Attack Surface Reduction Configuration and Activity

You are working as a SOC analyst responsible for reviewing endpoint security controls on a Windows workstation.

During a routine endpoint security assessment, you are asked to examine Microsoft Defender's Attack Surface Reduction configuration and determine whether the available event telemetry contains evidence of ASR rule activity.

The workstation is `DESKTOP-9MMM37V`, running Windows 11 Pro. Previous investigations showed that Microsoft Defender was operating in `SxS Passive Mode`. You must verify the current protection state rather than assume that ASR rules are actively enforcing protection.

### Investigation context

You begin by collecting system information and Defender protection status.

The current status again reports `SxS Passive Mode`, with real-time protection and several other protection properties reported as `False`.

You then retrieve the ASR rule identifiers, action values, and ASR-specific exclusions from Defender preferences.

The queried properties display blank. An initial inventory script generates a blank CSV row, which raises an evidence-quality concern: the script may be interpreting null values incorrectly.

You also examine standard Defender exclusions. Two path exclusions are displayed:

```text
C:\CompromisedWorkstationLab
C:\RansomwareDefenseLab
```

Controlled Folder Access reports value `0`, with no additional protected-folder or allowed-application entries displayed.

Next, you inspect the Defender Operational log. The queries for ASR Block, Audit, and Warn-mode override events display no records. However, the latest 50 Event ID 5007 messages show several Defender configuration changes, including changes to internal control entries.

The available event messages do not identify those control entries as specific ASR rules.

### Your assignment

As the assigned SOC analyst, determine:

1. What Defender operating mode and protection state were reported?
2. Were ASR rule IDs and action values returned?
3. Does the generated ASR inventory represent valid configuration evidence?
4. Which Defender path exclusions were displayed?
5. Were any ASR-specific exclusions displayed?
6. What Controlled Folder Access mode was reported?
7. Did the selected ASR event queries return any records?
8. What configuration changes were documented by Event ID 5007?
9. Can the internal control entries be mapped to ASR rule GUIDs using the collected evidence?
10. What additional validation is required before closing the investigation?

### Investigation constraints

This is a read-only investigation.

You must not:

- Enable or disable ASR rules.
- Modify Defender preferences.
- Add, remove, or modify exclusions.
- Change Controlled Folder Access settings.
- Disable tamper protection.
- Stop Defender services or drivers.
- Execute suspicious payloads to produce ASR events.

You may run corrected read-only collection commands to validate the accuracy of the inventory and exclusion reports.

### Expected analyst approach

Treat blank ASR preference properties as evidence that the queried properties returned no values. Do not automatically interpret them as explicitly disabled rules.

Validate the PowerShell inventory logic before accepting its output. A blank rule/action record must not be presented as a real ASR rule.

Treat the two displayed path exclusions as observed configuration values. Their names do not establish ownership, purpose, or malicious intent.

Treat Event ID 5007 as Defender configuration-change evidence. Do not automatically classify internal `Features\Controls` entries as ASR rule modifications without a documented mapping.

Finally, account for the endpoint's passive operating mode when describing what the collected configuration and events can establish.

### Expected outcome

Produce an investigation report that separates:

- Defender protection-state observations.
- ASR preference values returned by the query.
- Validated rule inventory results.
- Standard and ASR-specific exclusion observations.
- Controlled Folder Access configuration.
- ASR block, audit, and Warn-mode event results.
- Defender configuration-change observations.
- Collection limitations and unresolved questions.

The purpose of this scenario is to demonstrate how a SOC analyst inspects endpoint security controls, validates collection scripts, and avoids converting incomplete configuration data into unsupported security findings.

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

