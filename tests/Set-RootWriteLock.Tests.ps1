#Requires -Version 5.1
# Copyright (c) 2026 Kazuma Matsumoto
# SPDX-License-Identifier: MIT

# Pester tests for Set-RootWriteLock.ps1. They need Pester 5 or later; run them with
# tests/Invoke-Tests.ps1. Every test works on a new directory under the temporary
# directory of the current user, needs no elevation and opens no network connection.
# The file operations run with the token of the test process, the same token that an
# agent or a build script started by this user would have.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Pester shares the variables of BeforeAll and BeforeEach with the It blocks.')]
param()

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $tool     = Join-Path $repoRoot 'Set-RootWriteLock.ps1'
    $mySid    = [Security.Principal.WindowsIdentity]::GetCurrent().User

    # The checks that a file operation is denied or allowed need Windows to enforce the deny
    # entries for the token of the test process. In an elevated session, such as on the
    # windows-latest runner of GitHub Actions, a write into a subdirectory with an inherited
    # deny entry was allowed, and README.md lists an elevated session as not tested. There,
    # Assert-FileOp and Assert-Enforced skip those checks; the checks of the ACL entries and
    # of the output of the script still run.
    $isElevated = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isElevated) {
        Write-Warning 'Elevated session: the checks that a file operation is denied or allowed at run time are skipped (see Limitations in README.md); the checks of the ACL entries still run.'
    }

    function Initialize-TestRoot {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('root-lock-test-' + [guid]::NewGuid().ToString('N'))
        [void] [IO.Directory]::CreateDirectory((Join-Path $dir 'sub'))
        [IO.File]::WriteAllText((Join-Path $dir 'existing.txt'), 'v1')
        return $dir
    }

    # Takes out every explicit deny entry of the current user, then deletes the directory.
    function Clear-TestRoot([string] $Dir) {
        if (-not (Test-Path -LiteralPath $Dir)) { return }
        $acl = Get-Acl -LiteralPath $Dir
        $any = New-Object Security.AccessControl.FileSystemAccessRule(
            $mySid, 'Read', 'None', 'None', 'Deny')
        $acl.RemoveAccessRuleAll($any)
        Set-Acl -LiteralPath $Dir -AclObject $acl
        Remove-Item -LiteralPath $Dir -Recurse -Force
    }

    function Add-TestDeny([string] $Dir, [Security.AccessControl.FileSystemRights] $Rights) {
        $acl = Get-Acl -LiteralPath $Dir
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $mySid, $Rights, 'None', 'None', 'Deny')))
        Set-Acl -LiteralPath $Dir -AclObject $acl
    }

    function Get-TestDeny([string] $Dir) {
        @((Get-Acl -LiteralPath $Dir).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.AccessControlType -eq 'Deny' -and $_.IdentityReference.Value -eq $mySid.Value })
    }

    # Runs the operation and returns 'Allowed', 'Denied' (access denied anywhere in the
    # exception chain) or the type of any other exception. Cmdlet errors such as those of
    # Rename-Item are not terminating by default, so they are made terminating here.
    function Invoke-FileOp([scriptblock] $Operation) {
        $ErrorActionPreference = 'Stop'
        try {
            & $Operation | Out-Null
            return 'Allowed'
        } catch {
            $e = $_.Exception
            while ($null -ne $e) {
                if ($e -is [UnauthorizedAccessException]) { return 'Denied' }
                $e = $e.InnerException
            }
            return $_.Exception.GetType().FullName
        }
    }

    # Creates a file with cmd.exe, a separate program that knows nothing about the lock.
    # Returns the exit code of cmd.exe.
    function Invoke-CmdCreate([string] $File) {
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName               = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $psi.Arguments              = '/d /c "echo created> "{0}""' -f $File
        $psi.UseShellExecute        = $false
        $psi.CreateNoWindow         = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError  = $true
        $p = [Diagnostics.Process]::Start($psi)
        [void] $p.StandardOutput.ReadToEnd()
        [void] $p.StandardError.ReadToEnd()
        $p.WaitForExit()
        return $p.ExitCode
    }

    # Checks that Invoke-FileOp returns $Expected ('Allowed' or 'Denied') for the operation.
    # In an elevated session the operation does not run and nothing is checked.
    function Assert-FileOp([ValidateSet('Allowed', 'Denied')] [string] $Expected, [scriptblock] $Operation) {
        if ($isElevated) { return }
        Invoke-FileOp $Operation | Should -Be $Expected
    }

    # Runs other checks whose result depends on Windows enforcing the deny entries, such as
    # the exit code of cmd.exe or whether the file of a denied operation is missing.
    # In an elevated session nothing runs.
    function Assert-Enforced([scriptblock] $Check) {
        if ($isElevated) { return }
        & $Check
    }
}

Describe 'Set-RootWriteLock on a new temporary directory' {
    BeforeAll {
        $root = Initialize-TestRoot
    }
    AfterAll {
        Clear-TestRoot $root
    }

    It 'reports NotLocked before -Apply' {
        $r = & $tool -Path $root
        $r.Action  | Should -Be 'Status'
        $r.State   | Should -Be 'NotLocked'
        $r.Changed | Should -Be $false
        $r.Sid     | Should -Be $mySid.Value
    }

    It 'allows creating a file at the root before -Apply' {
        Assert-FileOp 'Allowed' { [IO.File]::WriteAllText((Join-Path $root 'before.txt'), 'x') }
    }

    It 'changes nothing with -Apply -WhatIf' {
        $r = & $tool -Path $root -Apply -WhatIf
        $r.Changed | Should -Be $false
        $r.State   | Should -Be 'NotLocked'
        Get-TestDeny $root | Should -BeNullOrEmpty
    }

    It 'adds one explicit, non-inherited deny entry with -Apply' {
        $r = & $tool -Path $root -Apply
        $r.Action  | Should -Be 'Apply'
        $r.State   | Should -Be 'Locked'
        $r.Changed | Should -Be $true
        $r.Path    | Should -Be (Resolve-Path -LiteralPath $root).ProviderPath

        $deny = @(Get-TestDeny $root)
        $deny.Count                  | Should -Be 1
        [int]$deny[0].FileSystemRights | Should -Be 6
        [string]$deny[0].InheritanceFlags | Should -Be 'None'
        [string]$deny[0].PropagationFlags | Should -Be 'None'
        $deny[0].IsInherited         | Should -Be $false
    }

    It 'denies creating a file at the root' {
        $file = Join-Path $root 'new.txt'
        Assert-FileOp 'Denied' { [IO.File]::WriteAllText($file, 'x') }
        Assert-Enforced { Test-Path -LiteralPath $file | Should -Be $false }
    }

    It 'denies creating a directory at the root' {
        $dir = Join-Path $root 'newdir'
        Assert-FileOp 'Denied' { [void] [IO.Directory]::CreateDirectory($dir) }
        Assert-Enforced { Test-Path -LiteralPath $dir | Should -Be $false }
    }

    It 'denies creating a file at the root from another program (cmd.exe)' {
        $file = Join-Path $root 'from-cmd.txt'
        Assert-Enforced {
            Invoke-CmdCreate $file | Should -Not -Be 0
            Test-Path -LiteralPath $file | Should -Be $false
        }
    }

    It 'denies renaming a root file to a new name and moving a file into the root' {
        Assert-FileOp 'Denied' { Rename-Item -LiteralPath (Join-Path $root 'existing.txt') -NewName 'renamed.txt' }
        [IO.File]::WriteAllText((Join-Path $root 'sub\move-me.txt'), 'x')
        Assert-FileOp 'Denied' { Move-Item -LiteralPath (Join-Path $root 'sub\move-me.txt') -Destination (Join-Path $root 'moved.txt') }
    }

    It 'still allows changing an existing root file and deleting one' {
        Assert-FileOp 'Allowed' { [IO.File]::WriteAllText((Join-Path $root 'existing.txt'), 'v2') }
        Assert-Enforced { [IO.File]::ReadAllText((Join-Path $root 'existing.txt')) | Should -Be 'v2' }
        Assert-FileOp 'Allowed' { Remove-Item -LiteralPath (Join-Path $root 'before.txt') }
    }

    It 'still allows creating files and directories inside a subdirectory' {
        Assert-FileOp 'Allowed' { [IO.File]::WriteAllText((Join-Path $root 'sub\inner.txt'), 'x') }
        Assert-FileOp 'Allowed' { [void] [IO.Directory]::CreateDirectory((Join-Path $root 'sub\deeper')) }
    }

    It 'changes nothing when -Apply runs again' {
        $r = & $tool -Path $root -Apply
        $r.State   | Should -Be 'Locked'
        $r.Changed | Should -Be $false
        @(Get-TestDeny $root).Count | Should -Be 1
    }

    It 'reports Locked with -Status' {
        $r = & $tool -Path $root -Status
        $r.State   | Should -Be 'Locked'
        $r.Changed | Should -Be $false
    }

    It 'takes the entry out with -Remove' {
        $r = & $tool -Path $root -Remove
        $r.Action  | Should -Be 'Remove'
        $r.State   | Should -Be 'NotLocked'
        $r.Changed | Should -Be $true
        Get-TestDeny $root | Should -BeNullOrEmpty
    }

    It 'allows creating a file and a directory at the root again after -Remove' {
        Assert-FileOp 'Allowed' { [IO.File]::WriteAllText((Join-Path $root 'after.txt'), 'x') }
        Assert-FileOp 'Allowed' { [void] [IO.Directory]::CreateDirectory((Join-Path $root 'afterdir')) }
        Assert-Enforced {
            Invoke-CmdCreate (Join-Path $root 'from-cmd.txt') | Should -Be 0
            Test-Path -LiteralPath (Join-Path $root 'from-cmd.txt') | Should -Be $true
        }
    }

    It 'changes nothing when -Remove runs again' {
        $r = & $tool -Path $root -Remove
        $r.State   | Should -Be 'NotLocked'
        $r.Changed | Should -Be $false
    }
}

Describe 'Set-RootWriteLock with existing deny entries and other identities' {
    BeforeEach {
        $root = Initialize-TestRoot
    }
    AfterEach {
        Clear-TestRoot $root
    }

    It 'reports Partial when only CreateFiles is denied, and -Apply completes the entry' {
        Add-TestDeny $root ([Security.AccessControl.FileSystemRights]::CreateFiles)
        (& $tool -Path $root).State | Should -Be 'Partial'
        $r = & $tool -Path $root -Apply
        $r.State   | Should -Be 'Locked'
        $r.Changed | Should -Be $true
        @(Get-TestDeny $root).Count | Should -Be 1
        (& $tool -Path $root -Remove).State | Should -Be 'NotLocked'
    }

    It 'keeps other denied rights of the same entry with -Remove' {
        Add-TestDeny $root ([Security.AccessControl.FileSystemRights]::WriteAttributes)
        (& $tool -Path $root -Apply).State | Should -Be 'Locked'
        (& $tool -Path $root -Remove).State | Should -Be 'NotLocked'
        $deny = @(Get-TestDeny $root)
        $deny.Count | Should -Be 1
        [int]$deny[0].FileSystemRights | Should -Be ([int][Security.AccessControl.FileSystemRights]::WriteAttributes)
    }

    It 'unlocks only the root when a hand-made deny entry is also inherited by subdirectories' {
        $acl = Get-Acl -LiteralPath $root
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $mySid, 'CreateFiles', 'ContainerInherit,ObjectInherit', 'None', 'Deny')))
        Set-Acl -LiteralPath $root -AclObject $acl
        (& $tool -Path $root).State | Should -Be 'Partial'
        (& $tool -Path $root -Apply).State | Should -Be 'Locked'

        $r = & $tool -Path $root -Remove
        $r.State | Should -Be 'NotLocked'
        Assert-FileOp 'Allowed' { [IO.File]::WriteAllText((Join-Path $root 'new.txt'), 'x') }
        $left = @(Get-TestDeny $root)
        $left.Count | Should -Be 1
        [string]$left[0].PropagationFlags | Should -Be 'InheritOnly'
        Assert-FileOp 'Denied' { [IO.File]::WriteAllText((Join-Path $root 'sub\new.txt'), 'x') }
    }

    It 'accepts a SID string for -Identity' {
        $r = & $tool -Path $root -Identity $mySid.Value -Apply
        $r.Sid   | Should -Be $mySid.Value
        $r.State | Should -Be 'Locked'
        Assert-FileOp 'Denied' { [IO.File]::WriteAllText((Join-Path $root 'new.txt'), 'x') }
        (& $tool -Path $root -Identity $mySid.Value -Remove).State | Should -Be 'NotLocked'
    }

    It 'leaves the current user unlocked when the entry is for another account' {
        $other = 'S-1-5-32-546'
        $r = & $tool -Path $root -Identity $other -Apply
        $r.Sid   | Should -Be $other
        $r.State | Should -Be 'Locked'
        (& $tool -Path $root).State | Should -Be 'NotLocked'
        Assert-FileOp 'Allowed' { [IO.File]::WriteAllText((Join-Path $root 'new.txt'), 'x') }
        (& $tool -Path $root -Identity $other -Remove).State | Should -Be 'NotLocked'
    }

    It 'uses the current directory when -Path is not given' {
        Push-Location -LiteralPath $root
        try {
            $r = & $tool
        } finally {
            Pop-Location
        }
        $r.Path | Should -Be (Resolve-Path -LiteralPath $root).ProviderPath
    }

    It 'throws for a directory that does not exist' {
        { & $tool -Path (Join-Path $root 'missing') -Apply } | Should -Throw '*not found*'
    }

    It 'throws for a file' {
        { & $tool -Path (Join-Path $root 'existing.txt') -Apply } | Should -Throw '*Not a directory*'
    }

    It 'throws for an account that does not exist' {
        { & $tool -Path $root -Identity ('no-such-account-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) } | Should -Throw '*Account not found*'
    }

    It 'throws for a path that is not on the file system' {
        { & $tool -Path 'HKCU:\Software' -Apply } | Should -Throw '*Not a file system path*'
    }
}

Describe 'Repository hygiene' {
    BeforeAll {
        $files = @(Get-ChildItem -LiteralPath $repoRoot -Recurse -File -Force |
            Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' })
    }

    It 'has only ASCII text files' {
        $bad = @($files | Where-Object {
            $bytes = [IO.File]::ReadAllBytes($_.FullName)
            @($bytes | Where-Object { $_ -gt 0x7E -or ($_ -lt 0x20 -and $_ -ne 9 -and $_ -ne 10 -and $_ -ne 13) }).Count -gt 0
        } | ForEach-Object { $_.FullName.Substring($repoRoot.Length) })
        $bad | Should -BeNullOrEmpty
    }

    It 'starts every script with the license lines and an empty line' {
        foreach ($f in @($files | Where-Object { $_.Extension -eq '.ps1' })) {
            $lines = @(Get-Content -LiteralPath $f.FullName -TotalCount 4)
            $lines[0] | Should -Be '#Requires -Version 5.1'
            $lines[1] | Should -Be '# Copyright (c) 2026 Kazuma Matsumoto'
            $lines[2] | Should -Be '# SPDX-License-Identifier: MIT'
            $lines[3] | Should -Be ''
        }
    }

    It 'parses without errors' {
        foreach ($f in @($files | Where-Object { $_.Extension -eq '.ps1' })) {
            $tokens = $null
            $errors = $null
            [void] [Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref] $tokens, [ref] $errors)
            @($errors).Count | Should -Be 0
        }
    }

    It 'has help with a synopsis, examples and a description for every parameter' {
        $help = Get-Help -Name $tool -Full
        [string]$help.Synopsis | Should -Not -BeNullOrEmpty
        @($help.examples.example).Count | Should -BeGreaterThan 0
        $own = @('Path', 'Apply', 'Remove', 'Status', 'Identity')
        foreach ($name in $own) {
            $p = @($help.parameters.parameter | Where-Object { $_.name -eq $name })
            $p.Count | Should -Be 1
            ($p[0].description | Out-String).Trim() | Should -Not -BeNullOrEmpty
        }
    }

    It 'has no mandatory parameter, so it never prompts in a session without a console' {
        $cmd = Get-Command -Name $tool
        foreach ($p in $cmd.Parameters.Values) {
            foreach ($a in @($p.Attributes | Where-Object { $_ -is [Management.Automation.ParameterAttribute] })) {
                $a.Mandatory | Should -Be $false
            }
        }
    }
}
