# LogRotateFence

**Linux Log Rotation Security & Integrity Governance Engine**

[![CI](https://github.com/felipewatter/logrotatefence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/logrotatefence/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/logrotatefence)](https://github.com/felipewatter/logrotatefence/releases)

[Português](README.md) | English

Offline security governance for Linux log rotation. Analyze normalized effective logrotate jobs and declared POSIX metadata, rather than log contents. Intended for infrastructure, SOC, Blue Team, SRE and DevSecOps.

![Architecture](docs/assets/architecture.svg)

## Features

24 audit rules and 5 change-rule types assess directory ancestry, ownership, mode bits, symbolic/hard links, configuration and hook digest allowlists, invocation identity versus `su`, create mode, log target overlap, copytruncate, and nominal retention. Strict bounded JSON and deterministic text/JSON/SARIF 2.1.0 reports; stable rule/job/field fingerprints and SHA-256 input digests. No third-party runtime dependencies, no network, no root access, no execution of hooks.

![Privilege boundary](docs/assets/trust-chain.svg)

## Quick start

```sh
git clone https://github.com/felipewatter/logrotatefence.git
cd logrotatefence
python -m logrotatefence audit --snapshot examples/baseline.json --policy examples/policy.json
python -m logrotatefence diff --snapshot examples/candidate.json --baseline examples/baseline.json --policy examples/policy.json --format json
```

Exit 0: no finding at or above threshold; 1: gate blocked; 2: invalid input or arguments. Default `high`; `--fail-on medium` includes medium findings. The fixtures are synthetic, including all sample hashes. Use independently reviewed policies and baselines. Reports omit raw paths, but job IDs and digests may be sensitive. SARIF has no source locations and GitHub code-scanning ingestion has not been tested.

## Tests and build

```sh
python -m compileall -q logrotatefence scripts tests
python -m unittest discover -s tests -v
python scripts/build.py
python scripts/smoke.py
```

Python 3.11–3.14; CI configured across Linux, Windows and macOS. Build a portable Python zipapp (interpreter not included), source ZIP and checksum file. Tag-triggered release runs the test matrix again before publishing.

## Trust and limitations

Not a native logrotate configuration parser, live scanner, collector or runtime policy enforcer. Requires independently normalized effective jobs, complete declared hook dependencies and ancestor metadata. Does not validate actual server file bytes, dynamic shell behavior, ACLs, SELinux, capabilities, mount boundaries, supplementary groups, TOCTOU or include/glob semantics. Root-centric rules are intentionally conservative and may produce false positives. `rotate × period_hours` is a nominal horizon, not evidence of actual retention. Size triggers, maxage, scheduling and disk pressure can change retention. SHA-256 is not authentication. No compliance certification. Consult the [logrotate manual](https://man7.org/linux/man-pages/man8/logrotate.8.html) and the [SUSE Security Team](https://security.opensuse.org/2025/10/01/summer-spotlight.html).

[Architecture](docs/ARCHITECTURE.md) · [Input contract](docs/INPUT.md) · [Rule catalog](docs/RULES.md) · [Threat model](docs/THREAT_MODEL.md) · [Releasing](docs/RELEASING.md) · [Security](SECURITY.md).

Maintainer: Felipe Silva ([@felipewatter](https://github.com/felipewatter)). [MIT](LICENSE).
