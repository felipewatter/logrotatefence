# Threat model

## Trust boundaries

Candidate JSON is untrusted; baseline and policy must be separately reviewed and protected. The external normalization and metadata collection process is trusted; this project cannot authenticate it. No filesystem traversal of declared paths, no shell or privileged operations, no network. Reports redact raw paths but preserve pseudonymous job identifiers, counts and digests.

| Threat | Control | Residual risk |
|---|---|---|
| Privileged rotation through untrusted path | Owner/mode checks along every ancestor; separate su context | ACL, mount, race, supplementary groups and live identity not modeled |
| Unexpected file redirection | Expected file/dir types; symlink and hard-link findings | Snapshot may be stale or forged; hard link count alone is not proof of misuse |
| Hook tampering | Approved script and dependency digests plus ancestor trust | Shell parsing and dynamic/transitive dependencies require external review |
| Config modification | Approved config digest and ancestor trust checks | Effective includes and merged sources must be independently validated |
| Log disclosure | Local policy checks on mode and creation ownership | ACLs, encryption and actual application ownership needs are external |
| Loss of audit history | Count/nominal horizon checks and copytruncate/size warnings | Not a runtime retention estimate or storage guarantee |
| Configuration drift | Compare jobs, fields, ancestor metadata, invocation identity | Baseline could be compromised; no embedded approval system |
| Malformed input | Strict JSON schema, bounded size and arrays, static error strings | Local input paths themselves must come from trusted storage; not a public upload service |
| CI compromise | Full SHA-pinned actions, read-only test jobs, isolated release job | Maintainer, runners and approved dependencies remain trusted |

Local conservative rules are not a full logrotate semantics implementation. No claim of actual privilege escalation, compliance or exhaustive detection. Findings are review signals. A PASS does not establish operational security. The policy may need carefully justified exceptions for legitimate service-owned logs. `su` does not make hooks nonprivileged. Never set trust IDs simply to suppress findings. Run only on authorized snapshots.
