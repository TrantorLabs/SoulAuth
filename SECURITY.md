# Security

## Reporting a vulnerability

Please don't report security problems in a public issue. Mail the maintainers, or use
GitHub's private vulnerability reporting. Include steps to reproduce — a reproduction
that runs is worth far more than a description.

## Known advisories, and why they are unreachable here

`cargo audit` currently reports 7. All of them come from transitive dependencies or from
APIs this project doesn't call. The reasoning is written out below so you don't have to
redo the analysis:

| Dependency | Advisory | Why it doesn't affect SoulAuth |
|---|---|---|
| `rsa 0.9` | RUSTSEC-2023-0071 (Marvin timing side channel) | **No fixed version exists, and none is coming soon.** The attack targets PKCS#1 v1.5 **decryption**. This project uses `rsa` purely as a PEM/DER codec (reading the private key, exporting `n`/`e` for JWKS); the RS256 **signing is done by `jsonwebtoken` through `ring`**, and `rsa` never performs private-key math at all. |
| `ring 0.16` | RUSTSEC-2025-0009 | The affected surface is `ring::aead::quic::HeaderProtectionKey`. This project does not use QUIC. |
| `ring 0.16` | RUSTSEC-2025-0010 (unmaintained) | Same as above; pulled in transitively by `jsonwebtoken 8`. |
| `idna 0.4` | RUSTSEC-2024-0421 (punycode label confusion) | `redirect_uri` is compared as an **exact string**, with no URL normalisation and no IDNA processing, so there is no redirect bypass to build. Email domain checks are plain string checks too. |
| `rkyv 0.7` | RUSTSEC-2026-0235 | A transitive dependency of SurrealDB; this project does not use its serialisation path directly. |
| `atomic-polyfill` | RUSTSEC-2023-0089 (unmaintained) | Transitive. |
| `proc-macro-error` | RUSTSEC-2024-0370 (unmaintained) | Build-time only; never reaches the runtime. |

### Advisories that were fixed rather than ignored

The table above is for advisories with no reachable fix. When a fixed version exists and
fits the existing constraints, the lock file is bumped instead — the ignore list must not
grow just because an entry is inconvenient.

| Dependency | Advisory | What was done |
|---|---|---|
| `ammonia 4.1.2` (via `surrealdb-core`) | RUSTSEC-2026-0193, RUSTSEC-2026-0213 (XSS in HTML sanitiser) | Bumped to 4.1.4 in `Cargo.lock`. SurrealDB only calls it from the SurrealQL `string::html::*` functions, which no query in this project uses, so the flaw was not reachable here — but the fix was free and the dependency tree got eight crates smaller. |
| `rustls 0.23.36` (via `surrealdb`, `reqwest`, `tokio-tungstenite`) | RUSTSEC-2026-0285 (TLS 1.3 handshake messages accepted across encryption-level boundaries) | Bumped to 0.23.45 in `Cargo.lock`. This one **was** reachable: `rustls` is the TLS client for the database connection, which production requires to be encrypted, and for outbound OAuth token exchange. |

### Why `axum` / `jsonwebtoken` aren't upgraded to clear `ring 0.16`

`ring 0.16` comes from `jsonwebtoken 8`, and `hyper 0.14` from `axum 0.6`. Upgrading
means going axum 0.6→0.8 (`Server` removed, `TypedHeader` moved out, extractor changes)
and jsonwebtoken 8→10, while the table above shows both advisories are unreachable here.
The risk of the change outweighs what it buys, so this is a **deliberate choice**, not an
oversight.

**CI enforces this.** The `dependency advisories` job runs `cargo audit` with exactly the
seven advisories above ignored, one `--ignore` flag each. Anything outside that list turns
the job red, so a newly published advisory cannot hide behind the old reasoning. The job
also stores the resolved dependency tree as a build artifact — going to look at the lock
file's history after an advisory lands is too late.

The job distinguishes a real advisory from a tooling failure. The advisory database is
maintained by others and its format moves: an entry written with CVSS 4.0 made an older
`cargo-audit` fail to parse the whole database, which reads like "the dependencies are
unsafe" when it means "the tool is out of date". That case fails the job with a message
naming the cause and the fix — bump the pinned `cargo-audit` version — so nobody reads a
format change as a security regression.

## November 2026 security dependency remediation

The public v0.4.0 application retains its release history and server database
format. The next development baseline updates the **remote Rust SDK** and
directly compatible dependency versions; it does not upgrade the SurrealDB
server datastore or relabel any historical release.

The reproducible compatibility experiment ran Rust 1.95.0, a real Cargo
build, 77 conformance tests and the *unchanged* seven-item `cargo audit`
exception policy: [GitHub Actions evidence](https://github.com/TrantorLabs/SoulAuth/actions/runs/43576621311).
This is necessary but not sufficient for deployment: the merged change also
requires full unit, live SurrealDB 3.2.4, migration and Docker CI before
acceptance.

| Previous locked dependency | Research assessment and action |
|---|---|
| `openssl 0.10.72` (eight recent advisories) | Native TLS is reachable in real network connections. Updated to `0.10.81` within the same 0.10 line; not ignored. |
| `quinn-udp 0.5.14` (RUSTSEC-2026-0538) | SoulAuth's HTTP-based identity/database paths do not themselves use QUIC UDP, but the old version is still undesirable in a resolved lock. Updated to `0.5.16` without an ignore. |
| `ammonia 4.1.8` (RUSTSEC-2026-0533) | Formerly pulled in by the embedded SurrealDB engine; no application feature intentionally invokes its HTML sanitization routines. The updated remote SDK dependency tree eliminates this crate. |
| `crypto-bigint 0.5.5` (RUSTSEC-2026-0387) | A side-channel concern for secret arithmetic. It was included transitively via the old database-core dependency graph. No longer present in the new lockfile; no unsupported direct upgrade was attempted. |
| `surrealdb 3.0.0` (RUSTSEC-2026-0453) | Old embedded KV engine paths are not a required part of SoulAuth's remote database client. Moved to split-engine `surrealdb 3.3.5`. |
| `surrealdb-core 3.0.0` (RUSTSEC-2026-0454) | The old embedded query engine carried a distinct unsafe `Send/Sync` data-race risk, fixed in the server core at 4.x. The application now depends on the **remote SDK without that engine crate**, so `surrealdb-core` is absent from `Cargo.lock`. |

The SDK 3.3.5 transition preserves the remote HTTP/WS feature selection
and requires **Rust 1.95.0** for its current dependency code. It is a client
upgrade, not a claim that the running database has been migrated from
SurrealDB 3.2.4 to server 4.x. The old security-advisory exceptions below
remain subject to their original documented reachability analysis. The current audit also reports
nonfatal unmaintained/yanked warnings, which are tracked separately and
must not be presented as a blanket statement of zero dependency risk.

### v0.4.1 dependency audit

- `serde_json` is updated from 1.0.149 to 1.0.157, fixing
  RUSTSEC-2026-0659, RUSTSEC-2026-0649 and RUSTSEC-2026-0650. The direct
  dependency also requires this patched minimum; no audit exception was added.
- A fresh audit also requires `lettre` 0.11.26 for RUSTSEC-2026-0665
  through RUSTSEC-2026-0669. Both the direct minimum and lockfile use this
  compatible patch release, retaining the existing audit exception list.
- `lettre` is updated from 0.11.23 to 0.11.24, fixing six SMTP advisories
  (RUSTSEC-2026-0560 through RUSTSEC-2026-0565). `url` is updated from
  2.5.8 to 2.5.9, fixing RUSTSEC-2026-0592. The lockfile also picks up their
  compatible `email-encoding` and `form_urlencoded` updates.
- RUSTSEC-2026-0620 applies only to the AVX-512 backend of
  `curve25519-dalek`. SoulAuth uses `ed25519-dalek 2.2`, which depends on
  `curve25519-dalek 4.1`; this branch has no patched compatible version.
  For 4.1.3, the vulnerable backend requires a nightly Rust build and an
  AVX-512 CPU. SoulAuth pins stable Rust 1.95.0 in `rust-toolchain.toml` and
  CI, so that backend is not selected. The CI audit ignores only this
  advisory, with this build constraint as its justification. Reassess the
  exception if the toolchain or Ed25519 dependency changes.

## Known limitations

- **The database login is namespace- or database-scoped in production, and the
  connection must be encrypted.** Both are checked at startup: if `DATABASE_URL` is not a
  loopback address, the process refuses to start on plaintext `http://`/`ws://`, and
  refuses to start with `DATABASE_USER=root`. On loopback neither is enforced, which is
  what keeps the quickstart to four variables.

  The reason these are gates rather than advice: the database holds every password hash,
  every session fingerprint and the OIDC signing key, so any hop on a plaintext link has
  all of them, and `root` turns one injection into whole-cluster access.
- **Registration returns 409 for a duplicate address**, so it can be used to probe
  whether an address is already registered. Password reset and resending a verification
  mail deliberately don't do this — both always return 200. That is a trade between
  usability and enumeration resistance, not an oversight.
- **ID token lifetime is hard-capped at 300 seconds** for every client, and there is no
  RFC 7662 introspection endpoint — so a relying party cannot observe a revocation
  inside that window. The cap is what bounds it.
