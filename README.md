# agent-root-lock

A PowerShell script that adds one NTFS deny entry to a directory, so that no process
that runs as you can create a new file or folder directly in that directory. It is made
for the root of a repository that an AI coding agent works in. Agents tend to leave
notes, logs, scratch scripts and test output at the root, and the guards inside the
agent do not catch every way a file gets there. Windows checks this entry itself, for
every process.

The script adds the entry with `-Apply`, takes it out with `-Remove` and reports it with
`-Status` (the default). It needs no elevation for a directory that you own, installs
nothing and opens no network connection. Everything below the root keeps working as
before.

## Contents

- [Threat model](#threat-model)
- [What the lock blocks](#what-the-lock-blocks)
- [Side effects](#side-effects)
- [Requirements](#requirements)
- [Install](#install)
- [Usage](#usage)
- [How to undo](#how-to-undo)
- [How it works](#how-it-works)
- [Limitations](#limitations)
- [Tests](#tests)
- [Related projects](#related-projects)
- [Credits and license](#credits-and-license)

## Threat model

The problem is clutter, not an attacker: an agent that works for you, but writes files
where you do not want them. The usual guards against that run inside the agent:

- instructions in the project files that the agent reads ("do not create files at the
  repository root")
- permission rules of the agent for tools and paths
- hooks that check a tool call before it runs, or a step that moves stray files away
  afterwards
- a sandbox mode of the agent, which usually still allows writes in the project
  directory, and the root is part of it

These are soft guards. The agent program applies them, and only to what it can see:

- A file-writing tool call is easy to check. A shell command is not: `python gen.py`,
  `npm run build` or `some-tool > out.txt` is judged from its command line, and what
  the started program writes is not visible to the agent.
- A sub-agent, a second agent, a plugin or a tool server can run with other settings.
- An instruction is followed by a model. Nothing enforces it.
- A hook with a bug, or with a path pattern that does not match, lets the file through.

The lock is a hard backstop under those guards. The entry is in the access control list
(DACL) of the directory, and Windows evaluates it each time a process asks to add an
entry to the directory. It does not matter which program asks or who started it. The
agent harness is not involved and does not have to recognize the command.

What the lock is not:

- **Not a boundary against a process that wants to get past it.** The owner of a
  directory can always change its DACL, and you normally have Full control of your own
  repository as well. Any process that runs as you, including the agent, can run
  `Set-RootWriteLock.ps1 -Remove` or `icacls.exe` and take the entry out. The lock stops
  careless and confused writes. It does not stop an agent that works against you; run
  such an agent as another account, in a container or in a virtual machine.
- **Not a lock for other accounts.** The entry names one account (you, or the account
  given with `-Identity`). Services, scheduled tasks and other users are not affected.
- **Not a lock for subdirectories.** The entry is not inherited. Stray files inside
  `src` or `docs` are not blocked; use `git status` and `.gitignore` for those.
- **Not write protection for existing files.** Files that are already at the root can
  still be changed and deleted. Each file has its own ACL.

An elevated process of the same account has the same user SID in its token, so the entry
applies to it as well, but an administrator can take ownership, change the DACL, or use
the backup and restore privileges. This release was not tested in an elevated session.

## What the lock blocks

Results of the tests on Windows 11 x64, as the user that owns the directory:

| Operation at the locked root | Result |
|---|---|
| Create a file (.NET, PowerShell cmdlets, `cmd.exe` redirection) | Denied |
| Create a directory | Denied |
| Rename a root file to a new name | Denied |
| Move a file from a subdirectory into the root | Denied |
| Create a hard link at the root | Denied |
| Change or append to an existing root file | Allowed |
| Delete a root file | Allowed |
| List the root | Allowed |
| Create files and directories inside an existing subdirectory | Allowed |
| `git add` and `git commit` of a changed root file | Allowed |

## Side effects

Remove the lock before you do any of these, then apply it again:

- **git commands that rewrite a tracked file at the root.** git replaces such a file by
  deleting it and creating it again. With the lock, the delete works and the create
  fails, so the file is missing from the working tree afterwards. In a test with git
  2.56.0, `git restore`, `git reset --hard` and `git stash` failed with "unable to create
  file ...: Permission denied" and left the root file deleted. `git switch` printed the
  same error but switched the branch and **exited with code 0**; a top-level file that
  only the target branch has was not created either. To repair the working tree: run
  `-Remove`, then `git checkout -- .` (or `git restore .`) at the root.
- **Editors that save through a temporary file.** A program that writes a new file next
  to the original and renames it over the original, or that keeps a backup, swap or
  lock file next to it, cannot save a root file. Editors that write in place can.
- **Adding a top-level file or folder on purpose**, including a new tool configuration
  file that a program wants at the root.

Writing the DACL of a directory makes Windows apply the inherited entries of the
directory to everything below it again. The inherited entries do not change, but on a
large tree this takes a moment: in a test, `-Apply` and `-Remove` each took about one
second on a directory with 20,000 files, and `-Status` took a few milliseconds.

## Requirements

- Windows with Windows PowerShell 5.1 or PowerShell 7. Tested on Windows 11 x64; see
  [Tests](#tests). Windows 10, Windows Server and ARM64 were not tested.
- A directory on NTFS. FAT and exFAT have no access control lists. Other file systems
  and network shares were not tested.
- The "Change permissions" right on the directory. You have it on a directory that you
  created. No elevation and no module are needed.

## Install

There is nothing to install. Copy `Set-RootWriteLock.ps1` to the machine; it does not
depend on the other files of this repository.

The script is not signed. If the execution policy blocks it, start PowerShell with
`-ExecutionPolicy Bypass`, or run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy
Bypass` in an open prompt. Both change the policy for that one process only. If you
downloaded a ZIP file, read the script first, then remove the downloaded-file mark with
`Unblock-File`.

## Usage

Run the script yourself, in your own terminal, not through the agent. `-Path` defaults
to the current directory; the output always shows the full path that was used.

```powershell
# Report the state of the repository root
.\Set-RootWriteLock.ps1 -Path C:\src\my-repo

# Lock it for the current user
.\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Apply

# Show what -Apply would change, without changing it
.\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Apply -WhatIf

# Unlock it
.\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Remove

# Lock it for another account, by name or SID
.\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Identity CONTOSO\build-agent -Apply
```

From `cmd.exe` or another shell:

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Apply
```

The script writes one object:

```
Path     : C:\src\my-repo
Identity : CONTOSO\alice
Sid      : S-1-5-21-1111111111-2222222222-3333333333-1001
Action   : Apply
State    : Locked
Changed  : True
```

| Property | Meaning |
|---|---|
| `Path` | Full path of the directory. |
| `Identity` | Account name of the entry; the SID when the name cannot be resolved. |
| `Sid` | SID of the account. |
| `Action` | `Apply`, `Remove` or `Status`. |
| `State` | `Locked` (both rights denied), `Partial` (only one of them) or `NotLocked`. |
| `Changed` | `True` when the DACL of the directory was written. |

`-Apply` on a locked directory and `-Remove` on an unlocked one change nothing and report
`Changed: False`. `-Verbose` prints one line about the result. An error (a missing
directory, a path that is not a directory, an unknown account, a failed write) stops
the script; with `powershell -File`, the exit code is then 1. `Get-Help
.\Set-RootWriteLock.ps1 -Full` shows the full help.

## How to undo

Any of these takes the lock out again:

```powershell
.\Set-RootWriteLock.ps1 -Path C:\src\my-repo -Remove
```

```
icacls "C:\src\my-repo" /remove:d "%USERNAME%"
```

`icacls /remove:d` removes **every** explicit deny entry of that account on the
directory, also ones that the script did not add. To name the account by SID, write it
with a leading asterisk (`*S-1-5-21-...`). `icacls "C:\src\my-repo"` lists the entry as
`DOMAIN\name:(DENY)(WD,AD)`.

In Explorer: Properties, Security, Advanced. The entry is a Deny entry for your account
with "Create files / write data" and "Create folders / append data", applied to "This
folder only".

If a git command ran while the lock was on and a root file is now missing, remove the
lock and run `git checkout -- .` at the root.

## How it works

The script adds this access control entry to the DACL of the directory:

| Field | Value |
|---|---|
| Type | Deny |
| Account | The user SID of the current token, or the SID of `-Identity` |
| Rights | `CreateFiles` and `CreateDirectories` (mask `0x6`) |
| Inheritance | None: the entry applies to this directory only |

On a directory, these two rights are `FILE_ADD_FILE` and `FILE_ADD_SUBDIRECTORY`.
Windows checks them on the parent directory whenever a new name is added to it: when a
file or folder is created, or when an entry is renamed, moved or linked into it.
Opening an existing file for writing is checked against the DACL of that file, and
deleting a file needs the delete right on the file, so neither is affected. Deny entries
come first in a DACL in canonical order, so the entry wins over the allow entries that
the directory inherits.

`-Apply` adds the entry with `AddAccessRule`, which merges it into an existing explicit
deny entry of the account with the same flags. After the write, the script reads the
DACL again and stops with an error when the entry is not there. `-Remove` calls
`RemoveAccessRule` with the same entry: it takes only the two rights out, for the
directory itself, and keeps any other right that an entry denies. `-Status` counts only
explicit entries that apply to the directory itself; a deny entry that the directory
inherits from its parent is not reported.

## Limitations

- The script manages explicit entries only. A deny entry inherited from a parent
  directory is neither reported nor removed.
- `-Remove` also takes the two rights off the directory itself when they come from an
  explicit deny entry that was made by hand and is inherited by the subdirectories.
  Windows then keeps that entry as an inherit-only entry, so the subdirectories stay
  denied; only the root is unlocked. If an explicit entry still denies one of the two
  rights on the directory after `-Remove`, the script writes a warning and reports
  `Partial` or `Locked`.
- Translating an account name to a SID, and a SID to a name for the output, can query a
  domain controller on a domain-joined computer. Pass a SID string to `-Identity` to
  skip the first lookup.
- Not tested: an elevated session, a second account (the setup in which the agent runs
  as an account that lacks the "Change permissions" right, which would also stop the
  agent from removing the entry), ReFS, network shares, Windows 10, Windows Server and
  ARM64.

## Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-Tests.ps1
```

The tests need Pester 5 or later. Windows ships Pester 3.4, which cannot run them;
install the tested version for the current user with:

```powershell
Install-Module Pester -RequiredVersion 6.2.0 -Scope CurrentUser -SkipPublisherCheck
```

[tests/Set-RootWriteLock.Tests.ps1](tests/Set-RootWriteLock.Tests.ps1) creates new
directories under your temporary directory and deletes them afterwards. On one of them,
the tests apply the lock, check that creating a file or a directory at the root is
denied (also from a separate `cmd.exe` process), that renaming and moving into the root
is denied, that existing root files and subdirectories still work, then remove the lock
and check that creating files works again. Further tests cover `-WhatIf`, repeated
`-Apply` and `-Remove`, the `Partial` state, other deny rights that `-Remove` must keep,
an inherited entry made by hand, `-Identity` with a SID and with another account, the
default path, and the error cases. The last group checks the repository: ASCII-only files, the license
lines, scripts that parse, help for every parameter, and no mandatory parameter. The
tests need no elevation and no network. The exit code of `Invoke-Tests.ps1` is the
number of failures.

On 2026-11-29, on Windows 11 x64, all 30 tests passed under Windows PowerShell
5.1.26100.9818 and under PowerShell 7.7.0, with Pester 6.2.0, in a session without
elevation. PSScriptAnalyzer 1.25.0 with
[PSScriptAnalyzerSettings.psd1](PSScriptAnalyzerSettings.psd1) reported no finding.

[.github/workflows/tests.yml](.github/workflows/tests.yml) runs the same tests under both
shells, and PSScriptAnalyzer 1.25.0, on the windows-latest runner of GitHub Actions. That
runner runs them elevated, so there the checks that a file operation is denied or allowed
are skipped with a warning; the checks of the ACL entries and of the script output still
run.

## Related projects

Other repositories by the same author:

- [windows-research-suite](https://github.com/y637F9QQ2x/windows-research-suite): the
  five tools below in one clone (git submodules), with a guide to which tool fits which
  task.
- [win-agent-probes](https://github.com/y637F9QQ2x/win-agent-probes): command-line
  PowerShell probes for Windows security research that print one JSON document each.
- [binja-agent-mcp](https://github.com/y637F9QQ2x/binja-agent-mcp): an MCP server for
  Binary Ninja, built for LLM agents.
- [windbg-hyperv-mcp](https://github.com/y637F9QQ2x/windbg-hyperv-mcp): an MCP server for
  Windows kernel and user-mode debugging of one Hyper-V guest.
- [hyperv-lpe-lab](https://github.com/y637F9QQ2x/hyperv-lpe-lab): PowerShell scripts for
  a headless Hyper-V lab.
- [winremote-session-ext](https://github.com/y637F9QQ2x/winremote-session-ext): an
  extension for winremote-mcp that reports the Windows logon session the server runs in.
- [ntscope-mcp](https://github.com/y637F9QQ2x/ntscope-mcp): a read-only MCP server that
  reports the live NT state of a Windows VM (processes, tokens, handles, objects, pipes,
  ALPC, services, AccessCheck) to LLM agents.

The author's blog: [y637f9qq2x.com](https://y637f9qq2x.com).

## Credits and license

Written by Kazuma Matsumoto ([y637F9QQ2x](https://github.com/y637F9QQ2x)). No third-party
code is included. The tests use [Pester](https://github.com/pester/Pester), which you
install separately under its own license.

License: MIT, Copyright (c) 2026 Kazuma Matsumoto. See [LICENSE](LICENSE). The script
also starts with a copyright line and an `SPDX-License-Identifier: MIT` line, so a copy
of the script alone still names its license.

To report a security problem in the script, see [SECURITY.md](SECURITY.md).

This project is not affiliated with or endorsed by Microsoft or by the maker of any AI
coding agent.
