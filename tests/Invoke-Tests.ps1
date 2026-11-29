#Requires -Version 5.1
# Copyright (c) 2026 Kazuma Matsumoto
# SPDX-License-Identifier: MIT

<#
.SYNOPSIS
    Run the Pester tests of the repository.

.DESCRIPTION
    Runs every *.Tests.ps1 file in this directory with Pester 5 or later and prints each
    test. Windows ships Pester 3.4, which cannot run these tests. Install a newer version
    for the current user with:
      Install-Module Pester -RequiredVersion 6.2.0 -Scope CurrentUser -SkipPublisherCheck
    -SkipPublisherCheck is needed because the copy that ships with Windows is signed by a
    different publisher.

    The tests need no elevation and no network. They create and delete directories under
    the temporary directory of the current user and start cmd.exe from System32.
    Exit codes: 0 when every test passed; otherwise the number of failed tests, setup
    blocks and test files, and at least 1 when no test passed. 3 when Pester 5 or later
    (or the version given with -RequiredVersion) is not installed.

.PARAMETER RequiredVersion
    Use exactly this version of Pester, for example 6.2.0. The workflow in
    .github/workflows/tests.yml installs that version and passes it here. Default: the
    highest installed version, which must be 5.0.0 or later.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1

.EXAMPLE
    pwsh -NoProfile -File .\tests\Invoke-Tests.ps1 -RequiredVersion 6.2.0
#>
[CmdletBinding()]
param(
    [string] $RequiredVersion
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$available = @(Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -ge [version]'5.0.0' })
if (-not [string]::IsNullOrWhiteSpace($RequiredVersion)) {
    $available = @($available | Where-Object { [string]$_.Version -eq $RequiredVersion })
}
if ($available.Count -eq 0) {
    Write-Output 'Pester 5.0.0 or later is not installed. Install it with: Install-Module Pester -RequiredVersion 6.2.0 -Scope CurrentUser -SkipPublisherCheck'
    exit 3
}
$module = $available | Sort-Object -Property Version -Descending | Select-Object -First 1
Import-Module -Name $module.Path -Force
Write-Output ('Pester {0}, PowerShell {1}' -f $module.Version, $PSVersionTable.PSVersion)

$config = New-PesterConfiguration
$config.Run.Path = $PSScriptRoot
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
$config.TestResult.Enabled = $false
$result = Invoke-Pester -Configuration $config

# A failure in BeforeAll or in a whole test file is not counted in FailedCount.
$failed = [int]$result.FailedCount + [int]$result.FailedBlocksCount + [int]$result.FailedContainersCount
if ($failed -eq 0 -and ($result.Result -ne 'Passed' -or [int]$result.PassedCount -eq 0)) {
    $failed = 1
}
exit $failed
