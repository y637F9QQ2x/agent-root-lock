# Security policy

## Reporting a vulnerability in the script

Report a security problem in the code of this repository privately, through GitHub
private vulnerability reporting: open the Security tab of the repository and choose
"Report a vulnerability". Do not open a public issue for it.

In scope:

- a way to make Set-RootWriteLock change the access control list of another directory
  than the one that it reports in `Path`, or add or remove other rights than
  CreateFiles and CreateDirectories
- a `State` of `Locked` while a process that runs as the account can still create a
  file or folder directly in the directory without first changing its access control
  list
- `-Remove` or `-Status` reporting `NotLocked` while the deny entry of the script is
  still in place
- the script running a command, starting a program, loading code or opening a network
  connection (apart from the account lookup that its help describes)
- secrets or personal data in the repository

Out of scope:

- that a process that runs as the locked account can take the deny entry out again.
  The owner of a directory can always change its access control list; README.md
  describes this limit.
- ways around the entry that need another account, an elevated token, or the backup,
  restore or take-ownership privileges.

Report a problem in the access checks of Windows itself to Microsoft.

Please include the PowerShell version, the Windows version, the file system of the
directory and the command line that shows the problem.
