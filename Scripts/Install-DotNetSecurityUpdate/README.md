# Script - Install .NET Framework Security Update (December 2026)

## Overview

This PowerShell script installs the **December 2026 .NET Framework security update** (CVE-2026-142748) from Windows Update on Windows 11 devices that do not have it yet.

Deployed via **Intune Script policy** and runs as SYSTEM. It can be assigned to every device: a device that already has the update exits straight away.

The script does **not** restart the device and does **not** remove anything.

---

## KB Numbers Covered

The update has a different KB number per Windows 11 version, so the script looks for all three:

| Windows 11 version | KB |
|---|---|
| 24H2 and 25H2 | KB5137282 |
| 26H1 | KB5137297 |
| 26H2 | KB5137299 |

To reuse the script for another update, edit the `$kbs` array at the top:

```powershell
$kbs = @('KB5137282', 'KB5137297', 'KB5137299')
```

---

## What It Does

1. Checks the installed hotfixes for any of the KBs. If one is present, it exits.
2. Checks the Windows Update history for an install that finished or is waiting for a restart. If it finds one, it exits.
3. Asks Windows Update (Windows Update Agent API) which of the KBs is offered to the device.
4. Downloads and installs the update.
5. Writes a transcript to `C:\ProgramData\Install-DotNetSecurityUpdate.log`.

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Installed, already present, or waiting for a restart |
| `1` | Not installed (the log says why) |

---

## Requirements

| Requirement | Details |
|---|---|
| **Platform** | Windows 11 24H2 or later |
| **Run As** | SYSTEM |
| **PowerShell** | 64-bit host |
| **Deployment** | Intune Script policy |
| **Update source** | Windows Update has to offer the update to the device. If you use Intune quality update policies with approval, approve the release first. |

---

## Intune Setup

### Step 1 — Upload the Script
1. Go to **Microsoft Intune Admin Center → Devices → Scripts and remediations → Platform scripts**
2. Click **Add → Windows 10 and later**
3. Fill in:
   - **Name:** `Install .NET Framework security update (Dec 2026)`
   - **Description:** `Installs the December 2026 .NET Framework security update from Windows Update on PCs that do not have it yet`
4. Upload `Install-DotNetSecurityUpdate.ps1`
5. Set options:
   - Run using logged-on credentials: **No**
   - Enforce script signature check: **No**
   - Run script in 64-bit PowerShell: **Yes**
6. Click **Next**

### Step 2 — Assign
1. Assign to a small pilot group first
2. Read the log on one pilot device (see Verification)
3. Then add the group that holds all devices

---

## Verification

On a target device, read the log:

```powershell
Get-Content 'C:\ProgramData\Install-DotNetSecurityUpdate.log' -Tail 30
```

Or check for the hotfix:

```powershell
Get-HotFix | Where-Object { $_.HotFixID -in 'KB5137282', 'KB5137297', 'KB5137299' }
```

---

## Notes

- The fix is only complete after the device **restarts**. The script never restarts it, so plan a restart notice or use the Restart action in Intune.
- A vulnerability scanner that checks .NET file versions can keep flagging a device until that restart.
- If the log says the update is not being offered, check the Windows version, that the release is approved, and that the device has synced.

---

## Author

Saeid Agheli — Intune Administrator
https://github.com/saeidagheli88
