#Requires -Version 5.1
# Copyright (c) 2026 Kazuma Matsumoto
# SPDX-License-Identifier: MIT

<#
.SYNOPSIS
    Add, remove or report an NTFS deny entry that stops one account from creating new
    files and folders directly in a directory, such as the root of a repository.

.DESCRIPTION
    Set-RootWriteLock manages one access control entry (ACE) in the DACL of a directory:

      type         Deny
      account      the current user, or the account given with -Identity
      rights       CreateFiles (add a file) and CreateDirectories (add a subdirectory)
      inheritance  none: the entry applies to the directory itself, not to its contents

    Windows checks the DACL in the kernel each time a process asks to add an entry to
    the directory. The deny entry therefore applies to every process that runs as the
    account, whatever started it: a shell, an interpreter, a build script, or an AI
    coding agent and every command that the agent runs.

    With the entry in place, the account can still:
      - list, read and delete the entries of the directory
      - change the files that already exist in the directory (each file has its own ACL)
      - create, change and delete anything inside the existing subdirectories
    The account can no longer:
      - create a new file or subdirectory directly in the directory
      - rename or move an entry into the directory under a name that is not there yet
      - save a file there with a program that first writes a temporary file next to it
      - let git rewrite a tracked file there: git switch, git restore, git reset --hard
        and git stash delete the old file and then cannot create the new one, so the
        file is missing until the entry is removed and the file is checked out again

    The deny entry is a guard against unwanted files, not a security boundary. The owner
    of a directory can always change its DACL, so a process that runs as the account can
    take the entry out again (with -Remove, icacls.exe or Set-Acl). See README.md.

    State changes: -Apply adds the deny entry to the DACL of -Path. -Remove takes the two
    rights out of the explicit deny entries of the account, for -Path itself, and keeps
    every other right in those entries; an entry that also applies to subdirectories
    keeps applying to them. -Status, the default, only reads. -WhatIf shows what -Apply
    or -Remove would do without changing anything.
    Elevation: not required when the account owns the directory or has the "Change
    permissions" right on it, which is the case for a directory that the account created.

.PARAMETER Path
    The directory to lock, unlock or check. Default: the current directory. The path
    must be on a file system with access control lists, such as NTFS (FAT and exFAT
    have none). After writing, -Apply reads the DACL again and stops with an error when
    the entry is not there.

.PARAMETER Apply
    Add the deny entry. When the directory is already locked for the account, nothing
    is changed.

.PARAMETER Remove
    Take the deny entry out again. When the directory is not locked for the account,
    nothing is changed.

.PARAMETER Status
    Report whether the directory is locked for the account. This is the default when
    neither -Apply nor -Remove is given.

.PARAMETER Identity
    The account that the entry applies to, as DOMAIN\name, name, or a SID string such as
    S-1-5-21-...-1001. Default: the account that runs the script. Translating a name can
    query a domain controller on a domain-joined computer.

.OUTPUTS
    One object with these properties:
      Path      full path of the directory
      Identity  account name (the SID when the name cannot be resolved)
      Sid       SID of the account
      Action    Apply, Remove or Status
      State     Locked (both rights denied), Partial (one of them) or NotLocked
      Changed   True when the DACL of the directory was written

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-RootWriteLock.ps1 -Path C:\src\my-repo

    Report whether new files and folders can be created in the root of C:\src\my-repo.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Apply

    Lock the root of the repository for the current user.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Remove

    Undo the lock, for example before adding a new top-level file or running a git
    command that creates one.

.EXAMPLE
    .\Set-RootWriteLock.ps1 -Apply -WhatIf

    Show the change for the current directory without writing it.
#>
[CmdletBinding(DefaultParameterSetName = 'Status', SupportsShouldProcess = $true)]
param(
    [Parameter(ParameterSetName = 'Apply')]  [switch] $Apply,
    [Parameter(ParameterSetName = 'Remove')] [switch] $Remove,
    [Parameter(ParameterSetName = 'Status')] [switch] $Status,
    [string] $Path = '.',
    [string] $Identity
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# CreateFiles is FILE_ADD_FILE (0x2) and CreateDirectories is FILE_ADD_SUBDIRECTORY (0x4)
# when the object is a directory.
$lockRights = [Security.AccessControl.FileSystemRights](
    [int][Security.AccessControl.FileSystemRights]::CreateFiles -bor
    [int][Security.AccessControl.FileSystemRights]::CreateDirectories)

function Resolve-LockDirectory {
    param([string] $LiteralPath)
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) {
        throw 'Path is empty.'
    }
    $resolved = @(Resolve-Path -LiteralPath $LiteralPath -ErrorAction SilentlyContinue)
    if ($resolved.Count -ne 1) {
        throw ('Directory not found: {0}' -f $LiteralPath)
    }
    if ($resolved[0].Provider.Name -ne 'FileSystem') {
        throw ('Not a file system path: {0}' -f $LiteralPath)
    }
    $full = $resolved[0].ProviderPath
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        throw ('Not a directory: {0}' -f $full)
    }
    return $full
}

function Resolve-LockAccount {
    param([string] $Name)
    if ([string]::IsNullOrWhiteSpace($Name)) {
        $current = [Security.Principal.WindowsIdentity]::GetCurrent()
        return [pscustomobject]@{ Sid = $current.User; Name = $current.Name }
    }
    if ($Name -match '^S-1-\d+(-\d+)+$') {
        $sid = New-Object Security.Principal.SecurityIdentifier($Name)
    } else {
        try {
            $sid = (New-Object Security.Principal.NTAccount($Name)).Translate([Security.Principal.SecurityIdentifier])
        } catch {
            throw ('Account not found: {0}' -f $Name)
        }
    }
    $display = $sid.Value
    try {
        $display = $sid.Translate([Security.Principal.NTAccount]).Value
    } catch {
        Write-Verbose ('No account name for {0}; the SID is shown instead.' -f $sid.Value)
    }
    return [pscustomobject]@{ Sid = $sid; Name = $display }
}

function Get-LockState {
    param(
        [Security.AccessControl.FileSystemSecurity] $Acl,
        [Security.Principal.SecurityIdentifier] $Sid
    )
    # Only explicit entries count: an inherited entry comes from the parent and is not
    # managed here. An inherit-only entry does not apply to the directory itself.
    $wanted = [int]$lockRights
    $denied = 0
    foreach ($rule in $Acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Deny) { continue }
        if ($rule.IdentityReference.Value -ne $Sid.Value) { continue }
        if (([int]$rule.PropagationFlags -band [int][Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $denied = $denied -bor ([int]$rule.FileSystemRights -band $wanted)
    }
    if ($denied -eq $wanted) { return 'Locked' }
    if ($denied -ne 0) { return 'Partial' }
    return 'NotLocked'
}

$full    = Resolve-LockDirectory -LiteralPath $Path
$account = Resolve-LockAccount -Name $Identity
$changed = $false

# The parameter sets allow only one of the switches.
$action = 'Status'
if ($Apply)  { $action = 'Apply' }
if ($Remove) { $action = 'Remove' }
if ($Status) { $action = 'Status' }

# AddAccessRule merges this rule into an explicit deny entry of the account with the same
# flags. RemoveAccessRule takes only these two rights, and only for this directory, out
# of the explicit deny entries of the account; an inheritable entry keeps its inherit-only
# part for the subdirectories.
$lockRule = New-Object Security.AccessControl.FileSystemAccessRule(
    $account.Sid,
    $lockRights,
    [Security.AccessControl.InheritanceFlags]::None,
    [Security.AccessControl.PropagationFlags]::None,
    [Security.AccessControl.AccessControlType]::Deny)

$acl   = Get-Acl -LiteralPath $full
$state = Get-LockState -Acl $acl -Sid $account.Sid

if ($action -eq 'Apply' -and $state -ne 'Locked') {
    $target = 'deny CreateFiles and CreateDirectories for {0} on {1}' -f $account.Name, $full
    if ($PSCmdlet.ShouldProcess($target, 'Add access rule')) {
        $acl.AddAccessRule($lockRule)
        Set-Acl -LiteralPath $full -AclObject $acl
        $changed = $true
        $state = Get-LockState -Acl (Get-Acl -LiteralPath $full) -Sid $account.Sid
        if ($state -ne 'Locked') {
            throw ('The deny entry was written, but the DACL of {0} does not show it. Does the file system support access control lists?' -f $full)
        }
    }
} elseif ($action -eq 'Remove' -and $state -ne 'NotLocked') {
    $target = 'deny CreateFiles and CreateDirectories for {0} on {1}' -f $account.Name, $full
    if ($PSCmdlet.ShouldProcess($target, 'Remove access rule')) {
        [void] $acl.RemoveAccessRule($lockRule)
        Set-Acl -LiteralPath $full -AclObject $acl
        $changed = $true
        $state = Get-LockState -Acl (Get-Acl -LiteralPath $full) -Sid $account.Sid
        if ($state -ne 'NotLocked') {
            Write-Warning ('{0} still has an explicit deny entry for {1} that this script did not add (State: {2}). Check it with: icacls "{0}"' -f $full, $account.Name, $state)
        }
    }
}

if ($state -eq 'Locked') {
    Write-Verbose ('{0} cannot create new files or folders directly in {1}. Undo with -Remove.' -f $account.Name, $full)
} else {
    Write-Verbose ('{0} is not locked for {1}.' -f $full, $account.Name)
}

[pscustomobject]@{
    Path     = $full
    Identity = $account.Name
    Sid      = $account.Sid.Value
    Action   = $action
    State    = $state
    Changed  = $changed
}
