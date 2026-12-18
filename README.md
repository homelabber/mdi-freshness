# mdi-freshness

> Defender for Identity already keeps an eye on your domain controllers. This repo gives it some extra perspectives.

**mdi-freshness** is a set of add-on detections, hunting queries and a dashboard for on-prem Active Directory. It is built entirely on telemetry that **Microsoft Defender for Identity (MDI)** and **Defender for Endpoint** on your DCs already collect. Think of it as a seasonal menu next to a kitchen that already knows its classics. MDI's built-in alerts handle the staples (DCSync, Golden Tickets, Kerberoasting, NTLM relay, password spray). These rules add 2026 tradecraft and the multi-step playbooks Microsoft Threat Intelligence has documented this year.

No new agents, sensors or licences. You only ask better questions of data you already have.

## What's in the box

| Path | What it does |
|---|---|
| [`AD-Detection-Gaps-2026.md`](AD-Detection-Gaps-2026.md) | The write-up: each technique, its 2026 evidence, how it relates to built-in MDI alerts, the KQL and sources. |
| `detections\01a`–`12` | **14 "AD Visibility" rules**. They cover 2026 techniques such as GPO-delivered ransomware, ResetNightmare/KerberLoss-style abuse, AD FS DKM ACL changes, edge-device service accounts, gMSA/LAPS reads and more. |
| `detections\13`–`19` | **7 "AD Sequence" rules**. These are multi-step attack chains from Microsoft Threat Intelligence reporting, stitched into a single alert (details below). |
| `detections\24`–`25` | **2 more "AD Visibility" rules** from the December 2026 refresh: the sMSA link hijack (CVE-2026-118148) and RC4 being explicitly switched back on. |
| `detections\rules.json` | Rule metadata (names, severity, MITRE mapping, deploy flags). |
| `Deploy-CustomDetections.ps1` | Creates the rules in Defender XDR through Microsoft Graph. Supports `-WhatIf`, `-Enable`, `-IncludeOptional` and `-UpdateExisting`. |
| `dashboards\AD-Gap-Workbook.json` | Sentinel workbook with **13 tiles**: crypto/NTLM posture, edge-account activity, LAPS/gMSA reads, the sequence views listed below, a Defender for Endpoint coverage check and two Windows Server hardening views. |
| `Export-Html.ps1` | Exports everything to **one self-contained HTML file** for offline review, change boards and people who prefer browsers to Git. |
| `dashboards\hunting\` | **15 hunting queries**: the same views for tenants without Sentinel, plus an ActionType discovery helper. Files 25–26 read Windows event logs and only run in Sentinel. |

## The sequences (Microsoft Threat Intelligence, Mar–Nov 2026)

Individually, most of these steps look like a normal Tuesday for an admin. In this order, on these hosts, they look much less normal.

| # | Chain | Seen with |
|---|---|---|
| 13 | RMM or tunnel tool (or a sneaky second ScreenConnect client) lands on a DC → NTDS.dit / hive extraction within 24h | Storm-2570, Storm-1175 (Medusa), SCKit |
| 14 | Scheduled task created on a DC → ntdsutil/archiver runs → task deleted within 15 min | Microsoft domain-compromise case studies |
| 15 | GPO edited → payload **and** trigger dropped in that policy's SYSVOL folder | GPO-ransomware case study, Storm-1175 |
| 16 | Privileged account's password reset by someone else → that account signs in | Domain-compromise case study |
| 17 | wmiexec/atexec/psexec/smbexec/DCOM/WinRM into a DC or Entra Connect | Domain-compromise and high-value-asset posts |
| 18 | Defender tampered with on a DC → mass deployment (PsExec `@list`, PDQ, remote GPUpdate) | Storm-2570, Storm-1175 |
| 19 | Fake help-desk Quick Assist/MSI/portable-runtime session → AD recon, LDAPS, AD CS Web Enrollment or WinRM toward Tier 0 | Teams IT-support impersonation, help-desk-to-AD CS intrusions |

Single steps that MDI or MDE already alert on (spray, Kerberoasting, suspicious service creation, NTLM relay, Defender-disabling GPOs, Entra Connect auth anomalies, AD CS ESC1/ESC8 abuse) are deliberately not duplicated.

**Sequence dashboard tiles:** AD kill-chain progression (accounts reaching 3+ stages in a week, now including MDI's AD CS alerts), RMM/tunnel tools on Tier 0 (flagging hosts with more than one instance), privileged password resets by actor, and inbound WinRM/RDP to Tier 0.

## December 2026 refresh

Threats moved, MDI moved, Windows Server moved. The rules followed:

- **MDI retired *Remote code execution attempt*** at the end of November, so rule 17 now watches DCs as well as Entra Connect. It also picked up DCOM and an `ApprovedRemoteAdmins` list, so your own WinRM sessions don't page you at 2 a.m.
- **SCKit** (Nov 13) sneaks a second ScreenConnect client onto machines that already run one. Rule 13 now approves RMM by *instance* rather than product name, and the RMM tile flags hosts with more than one instance.
- **Help desk → AD CS** (Oct 30): rule 19 now spots portable Bun, Python and Java runtimes (even renamed ones) and follows them to LDAPS and AD CS Web Enrollment. MDI's new ESC1/ESC8 alerts handle the certificates; this rule remembers how the attacker got in.
- **Rule 24, sMSA link hijack (CVE-2026-118148):** patched Nov 10, public proof of concept Dec 3. Watches `msDS-HostServiceAccount` writes and SPNs that move right after a computer rename.
- **Rule 25, RC4 explicitly re-enabled:** since the July 2026 Kerberos hardening, DCs default to AES-only. Anyone switching RC4 back on is either filing an exception or setting up a Kerberoast.
- **Coverage tile:** MDI sensor v3.x can now run without Defender for Endpoint. Sequences 13–19 need Defender for Endpoint, so this tile lists the DCs and identity servers where they'd be watching an empty room.
- **Windows Server tiles (Sentinel only):** KDCSVC RC4 events 201–209, and the enhanced NTLM auditing log that the October update backported to Server 2019/2022 DCs. Collect the DC System and `Microsoft-Windows-NTLM/Operational` logs with the Azure Monitor Agent, and maybe raise the NTLM log above its 1 MB default.

## Quick start

1. **Calibrate.** Run `dashboards\hunting\00-discover-action-types.kql` and align the string matches with what your sensors actually emit.
2. **Tune.** Fill in every `// TUNE` list: `GpoAdmins`, `EdgeAccounts`/`EdgeIPs`, `ApprovedJoiners`, `KnownDelegationTargets`, `TrustAccounts`, `ExtraDCs`, `ApprovedReaders`, `ApprovedRmm` (instance IDs or relay hosts, not binary names), `ApprovedResetters`, `ExtraEntraConnect`, `ApprovedRemoteAdmins`, `TierZeroExtra`, `CertAuthorities`, `ApprovedMsaAdmins`, `ApprovedRc4Accounts` and, for the coverage tile, `ExtraIdentityServers`. Empty allow-lists are honest, but loud.
3. **Rehearse.** Run each query in Advanced Hunting over 30 days, swapping `ago(1h)` for `ago(30d)`.
4. **Deploy.**
   ```powershell
   Unblock-File .\Deploy-CustomDetections.ps1
   .\Deploy-CustomDetections.ps1 -WhatIf -IncludeOptional
   .\Deploy-CustomDetections.ps1 -IncludeOptional          # rules are created disabled
   ```
   Add `-Enable` once you're happy with the noise level. Already deployed an earlier version? Add `-UpdateExisting` to update those rules in place.
5. **Dashboard.** In Sentinel, go to Workbooks → Add → Advanced editor and paste `AD-Gap-Workbook.json`. This needs the Defender XDR connector to stream the Identity* tables. No Sentinel? Save the `dashboards\hunting` queries as shared Advanced Hunting queries.

## HTML export

Sometimes the change advisory board wants a document, not a repo link. `Export-Html.ps1` packs the write-up, all 23 detections (metadata, MITRE links and KQL), the hunting queries and the workbook tiles into a single HTML file. It has no external CSS, scripts or fonts, so it opens offline and survives being emailed.

```powershell
Unblock-File .\Export-Html.ps1
.\Export-Html.ps1                                   # writes export\mdi-freshness.html
.\Export-Html.ps1 -OutputPath C:\temp\ad.html -Open # custom path, opens in your browser
```

The page includes:

- A filter box that searches names, MITRE IDs and categories.
- Copy buttons on every query.
- Severity badges.
- A **TUNE** flag on any rule whose allow-lists are still empty, which makes it a useful pre-deployment checklist.

The page follows your light or dark theme, and printing it expands every section. The write-up is rendered as Markdown on PowerShell 7+; on Windows PowerShell 5.1 it is embedded as plain text. The `export\` folder is git-ignored.

## Upgrading from an earlier version

The deploy script matches existing rules by **number**, so "AD Gap 17", "AD Visibility 17" and "AD Sequence 17" are all rule 17. Without switches it skips rules that already exist and only adds the new ones (24 and 25). To pick up the changed queries for 13, 17 and 19, and to rename old "AD Gap N" rules, run:

```powershell
.\Deploy-CustomDetections.ps1 -WhatIf -UpdateExisting -IncludeOptional   # preview
.\Deploy-CustomDetections.ps1 -UpdateExisting -IncludeOptional           # keeps each rule's on/off state
```

If you deployed the October version, you may have both "AD Gap N" and "AD Visibility N" copies of some rules. The script updates one of them, so delete the other in Defender XDR.

## Requirements

- MDI sensor v3.x on DCs (and on AD CS/AD FS servers where relevant), with automatic Windows auditing and directory-change (5136) auditing enabled. MDI now turns these on automatically unless you opted out.
- Defender for Endpoint on DCs and Tier-0 servers, for the process, file, registry and network sequences. Check the coverage tile.
- Optional, Sentinel only: the DC System and `Microsoft-Windows-NTLM/Operational` logs in the `Event` table, for the two Windows Server tiles.
- To deploy: a Graph app or user with `CustomDetection.ReadWrite.All`.

## Fine print

> ⚠️ **Not tested against a live tenant.** All 51 queries parse cleanly with Kusto.Language against an Identity*/Device*/Alert*/Event schema, and the deploy script builds all 23 payloads in `-WhatIf` mode. `-UpdateExisting` uses the Graph PATCH call, which hasn't been run against a real tenant either. MDI `ActionType` and `AdditionalFields` values are not fully documented, so expect to tweak them. Run in audit mode first, tune, then enable. Use at your own risk; no warranty, express, implied or Kerberos-signed.

## Sources

See the [Sources section](AD-Detection-Gaps-2026.md#sources) of the write-up. It covers the MDI alert catalog, CISA/ASD guidance, vendor research, the Microsoft Threat Intelligence and Microsoft Security blog posts behind sequences 13–19, and the Windows Server and CVE references behind the December 2026 refresh.
