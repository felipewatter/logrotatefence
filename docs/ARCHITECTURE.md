# Architecture

![Architecture](assets/architecture.svg)

`model.py` reads only explicitly supplied JSON files, rejects invalid schema and hashes the input bytes. `engine.py` evaluates all declared targets and ancestors with distinct invocation/rotation identities. Findings are aggregated by stable rule/job/field key; count counts affected observations. Drift compares normalized fields and relevant path metadata, including removed/new jobs. `cli.py` applies the threshold and renders text, JSON or location-free SARIF. No external service or database.

![Trust chain](assets/trust-chain.svg)

`build.py` creates fixed-metadata uncompressed ZIP archives; `smoke.py` exercises packaged CLI exit paths and verifies checksums. Build reproducibility applies to identical source bytes; Git CRLF conversion can change source archives across hosts. SHA-256 checks integrity, not authenticity. Use protected refs and signed evidence externally. Do not run untrusted candidate code in privileged CI.
