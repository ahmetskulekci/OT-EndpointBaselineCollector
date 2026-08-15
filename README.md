# OT Endpoint Baseline Collector

Read-only PowerShell tool that collects a security-configuration and
inventory baseline from a single Windows endpoint (Windows 7 → Windows 10)
in an OT / industrial-control environment, and writes it to one JSON file.

This tool does not judge anything: it does not decide "good/bad", does not
identify SCADA services, does not resolve SIDs to render a verdict, and
does not compare against localized strings. It only collects raw values
into a fixed schema. Pass/fail evaluation belongs to a separate analyzer
that consumes the JSON this tool produces.

## Files

| File                                 | Purpose                                                                            |
| ------------------------------------ | ----------------------------------------------------------------------------------- |
| `OT-EndpointBaselineCollector.ps1`   | The collector itself. Single file, zero external dependencies.                     |
| `Build-OT-Collector-Exe.ps1`         | Optional helper that compiles the `.ps1` into a standalone `.exe` via [PS2EXE](https://github.com/MScholtes/PS2EXE). Run on Windows only. |

## Guarantees

- **Collection only.** No registry key is written, no service is
  started/stopped, no file is modified, no remediation is performed. The
  only write operation in the whole script is the final JSON report.
- **No active probing.** No `Test-WSMan`, `Test-Connection`, or outbound
  HTTP calls. Remote-access state (RDP/WinRM) is read from local service
  state + registry only. Assumes the target is air-gapped — nothing goes
  out over the network.
- **PowerShell 2.0 baseline.** Runs unmodified from Windows 7 through the
  newest Windows 10 build. No `ConvertTo-Json` (PS 3.0+) — JSON is produced
  by a hand-written recursive serializer. Modern cmdlets
  (`Get-NetFirewallProfile`, `Get-BitLockerVolume`, `Get-MpComputerStatus`,
  `Confirm-SecureBootUEFI`, etc.) are used only when a capability probe
  finds them; otherwise the script falls back to WMI, the registry, or a
  built-in console tool (`netsh`, `auditpol`, `manage-bde`, `netstat`).
  No required third-party modules.
- **Windows XP / Server 2003 are out of scope.** The script won't crash on
  XP (every check is wrapped in try/catch) but no XP-specific path exists.
- **Low footprint.** Sets its own process priority to Idle on start.
  Expensive operations (ACL resolution) only run against a small,
  cheaply-filtered suspect set, never against every service/file.
- **Every check is isolated.** One check throwing an exception doesn't stop
  the script or affect any other check; it just gets `status: "error"`.

## Usage

### As a script

```powershell
.\OT-EndpointBaselineCollector.ps1
.\OT-EndpointBaselineCollector.ps1 -OutputPath "D:\baselines\out.json"
.\OT-EndpointBaselineCollector.ps1 -ScanFiles
```

Run elevated (as Administrator) for full coverage — several checks require
admin rights; without it, those checks simply report `status: "error"` and
everything else still completes. The report also records `isElevated` so
the analyzer knows which checks to trust.

| Flag                  | Default                                | Meaning                                                            |
| --------------------- | --------------------------------------- | -------------------------------------------------------------------- |
| `-OutputPath <path>`  | `<script folder>\<MACHINENAME>.json`   | Where to write the JSON report.                                    |
| `-ScanFiles`          | off                                     | Opt-in, disk-I/O-heavy cleartext-password string scan (section N). |

`-ScanFiles` never writes the matched line content to the report — only the
file path and line number — so the report itself can never leak a secret.

If your environment blocks `.ps1` execution (execution policy, no signing
infrastructure), build the `.exe` instead — see below.

### As a standalone `.exe`

Run this once, on any Windows machine with PowerShell 5.1+ and internet
access to the PowerShell Gallery (it does **not** need to be the OT
target):

```powershell
.\Build-OT-Collector-Exe.ps1
```

This installs the free/open-source `ps2exe` module if missing and compiles
`OT-EndpointBaselineCollector.ps1` into `OT-EndpointBaselineCollector.exe`.

The resulting `.exe` does **not** bundle its own PowerShell runtime — it
hosts whatever PowerShell engine is already installed on the machine it
runs on (v2 on Windows 7, newer on Windows 10). That keeps it consistent
with the script's zero-hard-dependency design: copy the single `.exe` to
the OT endpoint and run it, no `.ps1` file, no execution-policy prompt, no
module install needed on the target. It was built with `-requireAdmin`, so
launching it triggers a UAC elevation prompt automatically.

```
OT-EndpointBaselineCollector.exe
OT-EndpointBaselineCollector.exe -OutputPath "D:\out.json"
OT-EndpointBaselineCollector.exe -ScanFiles
```

## Output

One JSON file, `<MACHINENAME>.json` by default:

```json
{
  "machineName": "...",
  "scriptVersion": "1.0.0",
  "collectionTimeUTC": 1737000000000,
  "isElevated": true,
  "capabilities": { "...": "capability probe results" },
  "checks": [
    {
      "id": "smbv1",
      "category": "hardening",
      "value": 0,
      "status": "ok",
      "raw": "..."
    }
  ]
}
```

Every entry in `checks` follows the same fixed shape:

- **`id`** — stable identifier, independent of platform.
- **`value`** — the raw value (scalar, array, object, or `null`).
- **`status`**:
  - `ok` — value was read successfully.
  - `absent` — the key/value/feature does not exist on this host.
  - `error` — the query itself failed (exception, access denied, etc.).
  - `not_applicable` — the concept doesn't exist on this platform (e.g.
    Secure Boot on legacy BIOS / Windows 7).
  - `manual` — cannot be measured by software (e.g. BIOS password).
- **`raw`** *(optional)* — the underlying raw output (e.g. `netsh` text,
  an ACL dump) for checks where that's useful to keep alongside the parsed
  `value`.

`absent` / `error` / `not_applicable` are deliberately kept distinct — the
analyzer needs that distinction and should never collapse them.

## What it collects

- **Hardening** — SMBv1, WDigest, LLMNR, NTLM/LM policy, NetBIOS, USB
  storage, AlwaysInstallElevated, RPC, cached logons, token filter policy.
- **Accounts** — local users, built-in Administrator/Guest (raw SID, no
  judgment), Administrators group membership, lockout/password policy.
- **Firewall** — profiles, enabled inbound/outbound rules.
- **Remote access** — RDP deny/NLA/RPC settings, WinRM/RDP service state
  (no active probing).
- **Application control** — AppLocker/SRPv2, legacy SRP, Device Guard,
  PowerShell language mode, PowerShell v2 presence.
- **AV/EDR** — Defender status/exclusions, known EDR service
  presence+state (no "is this sufficient" judgment).
- **Audit/logging** — `auditpol` categories, PowerShell script
  block/module/transcription logging, command-line audit, event log sizes.
- **Network** — adapters (raw IPs/gateways — multi-homing detection is left
  to the analyzer), IP forwarding, routes.
- **Services** — full inventory, cheap unquoted-path detection, ACL dump
  only for that filtered suspect set.
- **OT application layer** — service run-as accounts (raw), DCOM/OPC
  Classic-relevant settings.
- **Integrity/physical** — BitLocker, Secure Boot, screen-lock timeout,
  BIOS password (flagged `manual`).
- **Persistence** — scheduled tasks, Run/RunOnce + Startup folders, WMI
  event subscription persistence.
- **Inventory** — OS info, installed KBs, installed programs, TCP/UDP
  endpoints, Wi-Fi profile names (no passwords), personal file counts by
  extension, browser-history file presence (existence only, no parsing).
- **Cleartext scan** *(opt-in, `-ScanFiles`)* — scoped, extension-limited
  string scan; reports file path + line number only, never the matched
  line content.

## Architecture (for anyone modifying the script)

The script is organized into five clearly marked regions:

1. **Platform Probe** — runs once, builds a capability table
   (`Get-Command ... -ErrorAction SilentlyContinue`), never branches on OS
   version.
2. **Declarative Registry Checks** — a data array (`$registryChecks`) plus
   one engine function (`Read-RegistryValueCheck`). Adding a simple
   single-value registry check is a new data row, not new code.
3. **Provider Layer** — the *only* place capability-driven branching
   happens (firewall, BitLocker, Defender, Secure Boot, routes, TCP/UDP
   endpoints, etc.). Every provider function normalizes its output to the
   same shape regardless of which method it used.
4. **Fixed Schema** — every check returns
   `{ id, category, value, status, raw? }` via `New-CheckResult`, wrapped
   by `Invoke-CheckSafely` as a second line of defense against unhandled
   exceptions.
5. **Manual JSON Serializer** — `ConvertTo-JsonManual`, a recursive,
   PS 2.0-compatible serializer with no `ConvertTo-Json` dependency.
   Unprintable/binary strings are base64-encoded rather than written raw.
