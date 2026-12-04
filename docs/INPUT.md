# Snapshot and policy contract — version 1

Inputs are UTF-8 JSON, max 4 MiB per file, all fields required, no unknown/duplicate keys, no nonfinite numbers. JSON integers must not be booleans. Paths must be canonical absolute POSIX paths, at most 512 characters, restricted ASCII segments (letters, digits, underscore, hyphen, period); no glob, repeated slash, dot segments or trailing slash except `/`. Job IDs are unique pseudonyms, 1–80 restricted ASCII characters. UIDs/GIDs are 0..4294967294. Modes are four-character octal strings. Digests are lowercase 64-character SHA-256 hex or null where expressly permitted.

## Snapshot root

`schema_version`: 1; `run_uid`, `run_gid`: declared invoker identity; `metadata`: up to 20,000 rows; `jobs`: 1..1,000 rows. A snapshot represents one invocation context, with one job per resolved log target. The trusted external normalization process must resolve include ordering, global/local directives, defaults, path expansion, actual scheduling context and dependency inventory. It must use lstat semantics, never silently follow a symlink or omit an ancestor, and take the snapshot from an approved collection environment. There is no collector in v1. Do not submit raw log contents or shell scripts. Do not fabricate missing evidence.

### Metadata row

| Field | Meaning |
|---|---|
| path | Canonical absolute path, unique |
| kind | file, dir, symlink, other |
| uid, gid | Declared owner and group |
| mode | POSIX octal mode |
| nlink | Positive link count |
| sha256 | File digest or null; non-files must use null |

Include `/`, every ancestor, every log/config/dependency and olddir if declared. File hashes are required by policy for config and hook dependencies, not for live log contents. A directory's hard link count is not compared to 1. The contract does not model inode/dev identity or ACLs.

### Job row

| Field | Meaning |
|---|---|
| id | Unique pseudonymous job identifier |
| config | Effective config artifact path (one declared source; merged include provenance must be checked externally) |
| log | One resolved exact log file path |
| olddir | Resolved archive directory or null (null = same directory) |
| su | null or `{uid,gid}` |
| create | null or `{uid,gid,mode}` |
| copytruncate | boolean |
| rotate | -1 for infinite, or 0..100000 |
| period_hours | Declared nominal schedule interval, 1..87600 |
| size_trigger | true if size can affect timing (including minsize/maxsize conservatively) |
| hooks | Up to 5 unique phases: firstaction, prerotate, postrotate, lastaction, preremove |

Hook row: `phase`, `script_sha256` (hash of exact normalized script bytes under your documented convention), `dependencies` (up to 100 distinct absolute file paths; include interpreters/executables and transitive dependencies where applicable). The engine does not parse or execute scripts or infer dependencies. An empty list triggers a finding. Explicit create fields are a local policy; copytruncate ignores create in logrotate.

## Policy root

`schema_version`=1; `trusted_uids`, `trusted_gids` (distinct lists including 0, max 1000); `approved_scripts` (digest list, max 1000); `approved_files` (absolute path -> digest map, max 20000); `protected_prefixes` (nonempty list, segment-boundary prefix matching); `min_rotations` (1..100000); `min_nominal_hours` (1..87600000); `allow_copytruncate`, `allow_infinite_rotation` (boolean). Do not approve broad paths or service owners without review. `trusted_gids` denotes fully trusted group membership, which must be established externally. No automatic policy discovery. All sample hashes and IDs are fictional.
