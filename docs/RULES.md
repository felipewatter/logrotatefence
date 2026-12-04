# Rule catalog

Local policy severity, not CVSS. LRF = audit, LRD = change. Each finding aggregates observations by rule, job and field. A pass is threshold-relative.

| ID | Severity | Meaning |
|---|---|---|
| LRF001 | high | Missing filesystem evidence |
| LRF002 | critical | Unexpected file type in trust chain |
| LRF003 | critical | Privileged operation crosses untrusted writable path |
| LRF004 | high | Multiple hard links on file |
| LRF005 | high | Log or archive directory outside protected prefixes |
| LRF006 | high | Log is accessible to other users or group-writable |
| LRF007 | high | Unsafe requested creation mode |
| LRF008 | high | Rotation identity differs from current log owner |
| LRF009 | high | Root rotation has no explicit non-root su on untrusted log chain |
| LRF010 | critical | Hook script digest not approved for privileged execution |
| LRF011 | high | Hook script digest not approved |
| LRF012 | high | Hook dependency inventory is empty |
| LRF013 | critical | Privileged configuration or hook dependency digest not approved |
| LRF014 | high | Configuration or hook dependency digest not approved |
| LRF015 | high | copytruncate disallowed by policy |
| LRF016 | medium | copytruncate can lose writes and ignores create |
| LRF017 | high | Rotation count below policy |
| LRF018 | high | Nominal count-times-period below policy |
| LRF019 | medium | Size trigger prevents time-based retention inference |
| LRF020 | high | Infinite rotation requires explicit policy approval |
| LRF021 | high | Duplicate log target in jobs |
| LRF022 | high | Creation ownership differs from effective rotation identity |
| LRF023 | medium | No explicit create or copytruncate behavior declared |
| LRF024 | high | Privileged invocation uses non-root rotation identity in untrusted chain |
| LRD001 | high | New rotation job requires review |
| LRD002 | high | Rotation job removed; review evidence continuity |
| LRD003 | high | Effective job configuration changed |
| LRD004 | high | Filesystem trust metadata changed |
| LRD005 | high | Invocation identity changed |

## Source mapping

Privilege identity, su, hooks, copytruncate and rotate behavior are grounded in the [logrotate manual](https://man7.org/linux/man-pages/man8/logrotate.8.html). Trust and ownership checks, hash approvals, drift gates and thresholds are conservative local policy, not official logrotate requirements. LRF024 signals review of a non-root rotation identity through an untrusted chain under a privileged invocation; it does not establish that privilege drop failed. LRF019 warns that time retention cannot be inferred from size-triggered rotation. LRF016 always warns when copytruncate is declared, even if policy permits it.
