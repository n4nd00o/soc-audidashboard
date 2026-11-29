# windows-local-admins

Lists the members of the local Administrators group (looked up by its well-known SID `S-1-5-32-544`, so the group name language does not matter) and flags broad principals and oversized membership. Remote plugin over WinRM, `privilege: user`. Needs Windows 10 / Server 2016 or newer (`Get-LocalGroupMember`).

## Findings

| ID | Severity | Raised when |
|---|---|---|
| `WIN-ADM-BROAD-GROUP` | high | Everyone, Authenticated Users, BUILTIN\Users, Anonymous or a Domain Users group is an administrator |
| `WIN-ADM-TOO-MANY` | low | more than 4 members |
| `WIN-ADM-MEMBERS` | info | the member list, for review |

## References

- CIS Microsoft Windows Benchmark 2.2
- ISO27002:2022 5.18, 8.2
