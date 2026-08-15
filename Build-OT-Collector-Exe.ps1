<#
    Run this ON A WINDOWS MACHINE with PowerShell 5.1+ (does NOT have to be
    the OT target — any admin workstation with internet access to the
    PowerShell Gallery works). It compiles OT-EndpointBaselineCollector.ps1
    into a standalone OT-EndpointBaselineCollector.exe using the free,
    open-source PS2EXE module.

    IMPORTANT: the resulting .exe still hosts the PowerShell engine that is
    already installed on whatever machine it runs on (v2 on Windows 7, up
    to the newest on Windows 10) — it does NOT bundle its own PowerShell
    runtime. That is exactly consistent with this collector's capability-
    detection design: copy the single .exe to the OT endpoint and run it,
    no separate .ps1 file, no execution-policy prompt, no module install
    required on the target.

    Usage on the build machine:
        .\Build-OT-Collector-Exe.ps1

    Then on the OT target:
        OT-EndpointBaselineCollector.exe
        OT-EndpointBaselineCollector.exe -OutputPath "D:\out.json"
        OT-EndpointBaselineCollector.exe -ScanFiles
#>

$ErrorActionPreference = 'Stop'

$sourceScript = Join-Path -Path $PSScriptRoot -ChildPath 'OT-EndpointBaselineCollector.ps1'
$outputExe    = Join-Path -Path $PSScriptRoot -ChildPath 'OT-EndpointBaselineCollector.exe'

if (-not (Test-Path -LiteralPath $sourceScript)) {
    throw "Source script not found next to this build script: $sourceScript"
}

if (-not (Get-Module -ListAvailable -Name ps2exe)) {
    Write-Host "[+] Installing ps2exe module (current user scope)..."
    Install-Module -Name ps2exe -Scope CurrentUser -Force -AllowClobber
}

Import-Module ps2exe -ErrorAction Stop

Write-Host "[+] Compiling $sourceScript -> $outputExe"

Invoke-ps2exe `
    -inputFile  $sourceScript `
    -outputFile $outputExe `
    -title       "OT Endpoint Baseline Collector" `
    -description "Read-only OT endpoint security baseline collector" `
    -version     "1.0.0.0" `
    -company     "" `
    -product     "OT Endpoint Baseline Collector" `
    -requireAdmin `
    -noConsole:$false

Write-Host "[+] Done: $outputExe"
