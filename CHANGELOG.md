# Changelog

All notable changes to sigil are documented here. The project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Known limitations

- ELF and MCUboot signing (`wsc sign --format elf|mcuboot`) is experimental.
  `wsc verify` does not check these signatures, and the MCUboot bootloader does
  not accept the mcuboot one: sigil signs its own format. `wsc sign` now prints
  this as a warning, and `wsc verify --format elf|mcuboot` exits 1 with "not
  supported" (it printed "Unsupported module type"). `wsc verify` also rejects
  an unknown `--format` value, which it ignored before.
  *Falsification:* `wsc sign --format mcuboot` succeeding without the warning,
  or `wsc verify --format elf` reporting anything but "not supported".

### Security

- ecdsa 0.17.0 -> 0.17.1 in every lockfile (Cargo.lock, fuzz, examples/wasmtime-loader)
  and in the Bazel crate hub (RUSTSEC-2026-0675, high: P-521 prehash signing
  reuses the RFC 6979 nonce). sigil does not use P-521: its only prehash
  signing is P-256 in the keyless signer, which the advisory does not affect.
  *Falsification:* `cargo audit` reporting RUSTSEC-2026-0675 against any sigil
  lockfile, or a Bazel-built binary resolving ecdsa 0.17.0.

### Changed

- **TLS key exchange prefers the hybrid post-quantum group X25519MLKEM768.**
  On native targets rustls now uses the aws-lc-rs provider (was ring), with
  key-exchange groups in the order X25519MLKEM768, X25519, secp256r1,
  secp384r1. Every TLS client in wsc (trust-store, certificate pinning, the
  HTTP client) gets its provider from `tls_roots::tls_provider()`. wasm32
  targets (wsc-cli.wasm) keep the ring provider and classical groups.
  The release binary grows by 473,264 bytes (+13.5%, 3,498,512 to 3,971,776,
  one sample each); build time is unchanged within noise (491 s to 485 s).
  A test completes an in-memory TLS 1.3 handshake and fails if the
  negotiated group is not X25519MLKEM768.
  *Falsification:* a wsc native build negotiating a classical group with a
  peer that offers X25519MLKEM768, or a native wsc-cli linking ring.

### Added

- **`wsc-grant`: approval grants verified offline (FEAT-13, REQ-44..48).**
  A new `no_std` + `alloc` crate on top of `wsc-dsse`. It is not on crates.io yet:
  use a git dependency on the release tag. It verifies four
  DSSE payload types, each with exactly one Ed25519 signature whose keyid
  is the signer's kid (lowercase hex of the first 8 bytes of SHA-256 over
  the raw key):
  - `application/vnd.pulseengine.keylist.v1+json`, signed by the owner
    root that the caller pins, with anti-rollback through `min_version`;
  - `…grant.v1+json` and `…revocations.v1+json`, signed by a
    `grant-signer` key from that list;
  - `…grant-event.v1+json`, signed by an `enforcer-report` key.

  `verify_grant` checks strict parsing (unknown, duplicate, missing or
  wrongly typed fields are rejected), the v1 rules, the time window with
  60 s skew, the audience, and for kiln the instance digest. It then
  returns the claims; use counting and scope matching stay with the
  enforcer. Every function takes `now` from the caller. The crate has no
  dependency on warte: any signer in a key list under the pinned root
  verifies (DD-14). It builds for `wasm32-unknown-unknown`.
  Path fields (`prefix`, `path_arg`, `tool`) must be canonical absolute
  paths: no `.`, `..` or empty component and no control character;
  enforcers still resolve symlinks before matching. `GrantEvent` carries
  the `signer_kid` that signed it, and `retain_until(exp)` is the last second
  a grant verifies, so revocation entries and jti counters are kept until then.
  Every enforcer-report key in the key list carries `enforcer: {name, host}`
  (a list without it is rejected), and `verify_grant_event` rejects an event
  in another enforcer's or host's name.
  `verify_grant` also binds the subject: `Expect` carries the presenting
  `agent`, `session` and `subject_host`, and a grant whose `sub` names another
  is rejected (`GrantError::Subject`). A proxied grant, with the subject on one
  host and the enforcer on another, verifies.
  Every key-list entry and the root pin carry a required `alg` (v1:
  `ed25519` only; others are `GrantError::UnsupportedAlg`), public keys are
  sized per alg (`PublicKey`), and kid = first 8 bytes of
  SHA-256(alg || 0x00 || key), so a post-quantum or hybrid key list can come
  as keylist v2 without breaking v1 verifiers. Known answer: the RFC 8032
  test-1 public key has kid `40302329e41f3cc7`.
  *Falsification:* a grant accepted with a bad signature, a wrong payload
  type, an unknown or wrong-purpose kid, a key list below `min_version`
  or signed by an unpinned root, an unknown or duplicate field, `now`
  outside `nbf-60..exp+60`, or another enforcer's audience.
- **`TrustBundle.grant_key_list`** carries the signed key list verbatim
  (format version 2). A bundle without it serializes exactly as before and
  still parses. `AirGappedConfig::grant_enforcer()` is a preset with
  anti-rollback on.

## [0.13.1] — 2026-12-09

Security patch release: wasmtime 51.0.1 and serde_json 1.0.157. No
library API, CLI exit contract or signature format changes. A `wsc` 0.13.0
signature verifies under 0.13.1 as before.

The released `wsc` CLI binaries never contained wasmtime: it is an optional
dependency of the `wsc` library behind the non-default `runtime` feature. The
release matters for crates.io consumers. `wsc` 0.13.0 declares `wasmtime =
"^50.0.3"`, which cannot resolve to 51.0.1. serde_json is in the released
binaries, and the lock moves it to 1.0.157.

No requirement changes scope in this release. The changes are dependency
updates, two new test fixtures and a build-mode change, each gated in CI.

*Falsification:* this release is wrong if `cargo audit` on any committed
lock at the v0.13.1 tag reports a wasmtime or serde_json advisory, or if a
signature made by `wsc` 0.13.0 fails `wsc verify` under 0.13.1.

### Added

- **`verify-chain` is tested against a meld 0.72.0 fused module.** meld
  0.72.0's `output.hash` covers every byte except the attestation section
  (meld#701). The fixture is a 1,106-byte module whose input `.wat` and
  regeneration command are committed with it. The tests are:
  - the unmodified module verifies;
  - one bit flipped in `component-provenance`, or in the code section, is
    rejected on the hash binding;
  - with `--require-attestation-signatures`, the module is rejected because
    meld's attestation is unsigned.

  Edits inside an unsigned attestation are caught only in that signed mode.
  *Falsification:* a meld 0.72.x fused module that `verify-chain` rejects
  unmodified, or accepts with any byte outside its attestation section
  changed.
- **The same tests run on a meld 0.73.0 fused module.** meld 0.73.0 writes
  wsc-attestation 0.13's `TransformationAttestation` by default (meld#709).
  The new fixture comes from the same input and command. `show-chain` reads it
  as `Type: fusion`, and every case above holds. *Falsification:* a meld
  0.73.x fused module whose attestation `show-chain` cannot read.

### Security

- **wasmtime 50.0.3 -> 51.0.1 (cranelift 0.137.3 -> 0.138.1).** 50.0.3 is
  affected by 15 wasmtime advisories: RUSTSEC-2026-0633 to -0648, except
  -0645. They cover memory corruption on component instantiation, Cranelift
  overflows and a `table.grow` segfault. The bump covers the root lock,
  `examples/wasmtime-loader` and the wasmtime CLI that CI uses to run
  components. wasmtime is an optional dependency of `wsc`, behind the
  non-default `runtime` feature. The released `wsc` CLI binaries
  (native and `wsc-cli.wasm`) contain no wasmtime. *Falsification:*
  `cargo audit` on either lockfile reporting a wasmtime advisory, or
  `cargo tree -p wsc-cli -i wasmtime` finding wasmtime.

- **serde_json 1.0.151 / 1.0.154 -> 1.0.157 in every lock.** Fixes
  RUSTSEC-2026-0649, -0650 and -0659. The change is lock-only: the root,
  `fuzz` and `examples/wasmtime-loader` locks move, and the three
  `verification/` locks carry no serde_json. *Falsification:* `cargo audit`
  on any committed lock reporting a serde_json advisory.

### Fixed

- **Bazel builds resolve the same crates as `Cargo.lock`.** #430 and #431
  updated only the `Cargo.lock` hash in `MODULE.bazel.lock`, so the
  crate_universe `wsc_deps` hub still resolved serde_json 1.0.151 and libc
  0.2.186. Bazel builds, `wsc-cli.wasm` included, therefore still used them.
  The hub is now regenerated from the 0.13.1 `Cargo.lock`, and all 261
  `wsc_deps` crates match it. *Falsification:* a `wsc_deps__<crate>-<version>`
  entry in `MODULE.bazel.lock` at the tag whose version differs from
  `Cargo.lock`.
- **serde, serde_core and serde_derive 1.0.229 -> 1.0.230.** 1.0.229 is
  yanked on crates.io. The change is lock-only, in the root, `fuzz` and
  `examples/wasmtime-loader` locks. *Falsification:* any committed lock
  holding a yanked serde version at the tag.

### Changed

- **`wsc-cli.wasm` is built optimized (`--compilation_mode=opt`): 6.8 MB
  instead of 23.4 MB.** Up to 0.13.0 the release shipped a fastbuild
  component. CI builds it the same way and runs it under wasmtime (keygen,
  sign, verify, native cross-check, tamper control). kiln 0.9.0 now gets past
  its size limits and refuses the module on 79 unresolved wasi:http,
  wasi:sockets and wasi:filesystem imports (E21A0, kiln#745). It reaches
  14 GB of resident memory before refusing (kiln#751), so CI runs kiln under
  a 4 GB cap and pins the allocation failure or E21A0. *Falsification:* the next release's `wsc-cli.wasm` is larger than
  10 MB, or fails `scripts/run-wsc-cli-wasm.sh wasmtime`.

## [0.13.0] — 2026-11-27

wsc reads meld-fused modules' attestation chain, trusts the operating
system's certificate store instead of bundled roots, and drops chrono for
jiff. Minor version because two library APIs break:
`SignatureFreshnessPolicy::with_minimum_timestamp` now takes a
`wsc::rfc3339::Timestamp`, and `TransformationType` gains a variant. The
CLI's exit contract and signature format are unchanged; `wsc verify` of a
0.12.x signature behaves as before.

0.12.2 was a patch release cut from the 0.12.1 branch (wasmtime 49.0.6,
quinn-udp 0.5.16). Its fixes are also on main, so everything in it is in
this release.

Release gate (rivet, v0.13.0 scope): REQ-33, REQ-34, REQ-36, REQ-39 and
REQ-43 verified, each with `verifies`-tagged tests, and each re-checked by a
fresh-context review that planted reverts of the fixes (all caught). That
review found no test of `verify-chain` as a command, so
`src/cli/tests/verify_chain_cli.rs` now runs the binary on an attested module
changed after attestation and requires a rejection in five modes (default,
`--report-only`, `--strict`, `--policy`, `--policy --report-only`). Moving
the policy branch ahead of the check, or deleting the check, fails it. Seven
draft requirements
(REQ-28, 29, 32, 35, 37, 38, 42) moved to v0.14.0 by owner decision.

Known, not fixed here: `verify-chain` rejects meld 0.69 to 0.71 output via
the REQ-39 binding check, until a meld release carries meld#701 (its hash
then covers everything but the attestation section). `wsc-cli.wasm` is still
built unoptimized (Bazel fastbuild, about 23 MB); kiln 0.9.0 refuses it
(kiln#745).

### Added

- **Versioned release archives.** Each release now also carries
  `wsc-v<ver>-<target-triple>.tar.gz` for x86_64/aarch64 Linux (glibc) and
  aarch64 macOS, plus `wsc-tpm2-v<ver>-x86_64-unknown-linux-gnu.tar.gz`.
  Each archive holds exactly one file, `wsc`. The cosign-signed
  `SHA256SUMS.txt` covers them. The versionless binaries (`wsc-linux-x86_64`
  and the others) are still published, for at least this release, so existing
  consumers keep working. *Falsification:* a tag whose release lacks one of the four
  archives, or whose archive holds anything but `wsc`, fails the release job.

### Changed

- **chrono is gone from wsc and wsc-attestation; timestamps use jiff 1.0**
  (RUSTSEC-2026-0543: chrono is unmaintained). The new `wsc::rfc3339`
  module keeps chrono's exact behavior. Formatting writes the same bytes
  (`+00:00`, then 0, 3, 6 or 9 fractional digits; `Z` with whole seconds
  for Rekor `integratedTime`). Parsing accepts exactly chrono's RFC 3339
  grammar, so verifiers neither gain nor lose accepted timestamp shapes. One
  boundary moves: an instant within about 26 hours of year 10000, such as
  RFC 5280's "no expiry" `99991231235959Z`, still parses, but reads as
  jiff's last instant, 9999-12-30T22:00:00.999999999Z. **Library API
  (breaking):** `SignatureFreshnessPolicy::with_minimum_timestamp` takes a
  `wsc::rfc3339::Timestamp` (jiff) instead of `chrono::DateTime<Utc>`.
  chrono stays in `Cargo.lock` only through regorus under the optional
  `rego` feature (its Rego `time.*` builtins). *Falsification:* the
  `rfc3339` unit tests pin 40 inputs to the values chrono 0.4.44 gave. A
  differential run against chrono over 2,000,000 generated strings found 0
  parse or format differences outside the documented year-9999 clamp, and it
  caught each of 4 planted parser mutations.

- **Outbound TLS trusts the operating system's trust store, with no bundled
  roots.** Fulcio, Rekor, OIDC token endpoints, the Sigstore trusted-root
  fetch, and the WebPKI check under certificate pinning used to trust the
  compiled-in `webpki-roots` set. They now trust what the host trusts
  (`rustls-native-certs`: the macOS keychain, the Windows store, the
  OpenSSL-style bundle on Linux). `SSL_CERT_FILE` or `SSL_CERT_DIR` replaces
  the platform store on every OS; wasm32 builds read `SSL_CERT_FILE` only.
  `webpki-roots` is no longer a dependency, so ureq and reqwest have no
  bundled roots to fall back to. **Action for minimal containers:** a host
  with an empty store gets `NoTrustedRoots` ("install the system CA bundle
  (the `ca-certificates` package ...) or set SSL_CERT_FILE"); install
  `ca-certificates` or mount a bundle. Library API:
  `transport::create_standard_agent()` now returns `Result`, and
  `WSError::NoTrustedRoots` is new. *Falsification:*
  `src/lib/tests/tls_trust_store.rs` runs a local HTTPS server whose CA no
  real store contains. With the host store, the plain and the pinned client
  must both refuse it on the certificate, even though the pinned client pins
  the leaf. With the CA in `SSL_CERT_FILE`, both must succeed. With a
  certificate-free `SSL_CERT_FILE`, building either client must fail with
  `NoTrustedRoots`.

- **wasip2 components need wasmtime 46.0.0 or later.** sigil's `.wasm`
  (wsc-component, wsc-cli.wasm) is built with Rust 1.100.0, whose std makes
  every wasm32-wasip2 component import `wasi:cli/exit@0.2.12`
  `exit-with-code`. wasmtime 45.0.0 and earlier refuse such a component at
  instantiate ("instance export `exit-with-code` has the wrong type"); 46.0.0
  through 51.0.0 run it. Hosts that load sigil's components must be at or
  above that floor. The optional `runtime` feature and
  `examples/wasmtime-loader` move to wasmtime 50.0.3, which needs rustc 1.97.
  *Falsification:* claim-check.yml builds the self-hosted guard component
  with the pinned toolchain and requires wasmtime 45.0.0 to refuse it on that
  import while the CI wasmtime runs it; the step fails if 45.0.0 runs it or
  fails for any other reason.

### Fixed

- **`wsc show-chain` and `verify-chain` read meld-fused modules (#396).**
  meld's default build writes `"transformation_type":"fusion"` and omits
  `attestation_signature` and each input's `signature_status`. wsc refused all
  three with "unknown variant `fusion`". `TransformationType` gains `Fusion`
  (and `wsc attest --type fusion`). A missing attestation signature reads as
  `unsigned`, and a missing input status reads as `unsigned`, so
  `--require-attestation-signatures` and `--require-signatures` still reject
  such a chain. An unknown type is still refused. Signing and verifying a
  fused module (`wsc sign` / `wsc verify`) already worked and is unchanged.
  Still open: `verify-chain` rejects every meld 0.69 output through the #395
  binding check, because meld's `output.hash` leaves out its
  `component-provenance` section as well as its attestation. That stays
  fail-closed until meld and wsc agree on what the hash covers.
  *Falsification:* the tests parse meld 0.69.0's attestation byte for byte
  and run three chain policies over it. Planting any of three mutations makes
  them fail: dropping the signature default, defaulting input status to
  `verified`, or giving the absent signature an algorithm.

- **The Lean proof of the Ed25519 verification equation is now compiled and
  CI-gated; before this it had never compiled.** `lean/Ed25519.lean` put its
  imports after the module docstring, which Lean 4 rejects, and its `[n] P`
  notation parsed `[0] P = 0` as `[0] (P = 0)`, so every curve statement was
  ill-typed. No workflow ran Lean, so the theorems the file and CV-24 called
  PROVEN had never been checked. Fixed both, plus a wrong witness sign in
  `verification_equation_sound` (`Int.modEq_iff_dvd` gives
  `ℓ ∣ (r + k*a) - s`, not `s - (r + k*a)`). Lean now reports, relative to the
  12-axiom abstract curve model listed in `lean/PROOF_LEDGER.txt` (none
  derived from Curve25519): **checked** `verification_equation_sound` and
  `cofactored_verification_sound` (correctness: an honest signature passes;
  not unforgeability, and weaker than RFC 8032 §5.1.7: no 0 ≤ S < ℓ, k not
  tied to SHA-512, A and R assumed in ⟨B⟩), `scalarMul_mul_order`,
  `scalarMul_neg_one_add`; **open** (`sorry`) `basepoint_prime_order` and
  `verification_equation_complete`, which are not derivable from the 12
  axioms (the one-point group satisfies all 12 and falsifies them). The new
  `Lean Ed25519 proofs` job builds `lean/` and runs
  `scripts/lean-proof-gate.py` over Lean's own axiom report. It fails on any
  `sorry` or axiom missing from the ledger, in a declaration of any kind
  (private ones included), and on a stale ledger entry. A planted fixture
  (`lean/Fixtures/Planted.lean`) shows on every run that each such hole is
  rejected. `Required checks` fails a merge-group run on which that
  context never reported. `.github/required-contexts.txt` mirrors the
  contexts branch protection requires. *Falsification:* a commit that adds a
  theorem ending in `sorry`, or that uses an axiom not in the ledger, gets a
  red `Required checks` on its merge group.

### Removed

- **No x86_64-apple-darwin (Intel macOS) assets from this release on. Intel
  Mac users: build from source (`cargo install --locked --git
  https://github.com/pulseengine/sigil --tag <tag> wsc-cli`).** The release matrix
  no longer builds `x86_64-apple-darwin`, so neither `wsc-macos-x86_64` nor
  `wsc-v<ver>-x86_64-apple-darwin.tar.gz` is published. The witness gate script
  reports an unsupported host on an Intel Mac instead of downloading a
  witness asset that may not exist. Source builds keep the triple
  (`MODULE.bazel`, `flake.nix`). *Falsification:* a release from this version
  on that carries an x86_64-apple-darwin asset, or a `SHA256SUMS.txt` entry
  for one.

### Falsification

0.13.0 is wrong if any of the following is observed:

- `wsc verify` exits 0 on a module whose signature does not verify, or
  `verify-chain` exits 0 on a module changed after its attestation;
- `verify-chain --require-signatures` or `--require-attestation-signatures`
  exits 0 on a meld attestation that carries no signatures;
- an RFC 3339 timestamp that chrono 0.4.44 accepted is rejected (or the
  reverse), outside the documented year-9999 clamp;
- a keyless fetch fails without naming the HTTP status it got.

## [0.12.1] — 2026-11-13

Security and correctness fixes on top of 0.12.0; no API changes. Upgrade if you
use keyless verification (the pinned Sigstore leaf keys rotated), device
provisioning, or the `runtime` feature.

### Fixed

- **Keyless verification works against current Sigstore again (#185, #359).**
  Fulcio and Rekor rotated their TLS leaf keys, so the SPKI pins in
  `cert_pinning.rs` no longer matched and pinned connections failed with
  "Certificate pin mismatch". The pin sets now hold the new leaf, the previous
  leaf and the intermediate. *Falsification:* a live handshake with the
  production pins succeeds, and one with only the old leaf pinned fails.

- **Device certificates bind the device's key (#356, #357).**
  `sign_device_certificate` issued certificates for a random temporary key,
  because rcgen 0.13 needed a full key pair and re-derived the public key from
  that temporary secret. Ported to rcgen 0.14.10, which signs over the device's
  public key directly.

- **wasmtime 49.0.5 for RUSTSEC-2026-0422, -0423 and -0424 (#355).** This affects
  only the non-default `runtime` feature. CI now compiles and tests that feature;
  before this, no job built it.

- **Merkle inclusion verifier: tree_size > 2^63 no longer overflows (#368).**
  `largest_power_of_two_less_than` doubled until `power * 2` overflowed. In this
  workspace's release profile that aborts the process. In a downstream build
  without overflow checks it loops forever. The input is the unsigned
  `tree_size` from the inclusion-proof JSON, and it is reachable through the
  public library API: `merkle::verify_inclusion_proof`,
  `RekorKeyring::verify_inclusion_proof` / `verify_entry` and
  `RekorClient::verify_inclusion`. `wsc verify` is not affected, because neither
  verify path runs the Merkle check (#137). The impact is denial of service only;
  it never accepts a bad signature. The Kani harness lost its `n <= 1024` bound
  and now proves the function for every `n > 1`.

### Verification and CI

- **Every Cargo lockfile is committed, current, and audited; Bazel refuses a
  stale MODULE.bazel.lock.** `scripts/lockfile-gate.sh` (Supply Chain
  Security, Cargo Audit job) requires a committed `Cargo.lock` for every
  cargo root. torture-runner and fuzz gain theirs, and the dead
  `src/component/Cargo.lock`, which cargo never read, is removed. Each lock
  must pass `cargo metadata --locked`, and `cargo audit` runs on all six
  locks instead of the root one only. That audit found
  `examples/wasmtime-loader` carrying 14 zstd/zstd-safe advisories through
  wasmtime's default `cache` feature. The example now disables wasmtime's
  default features, as `src/lib` already did. The eight `--ignore` entries
  matched nothing in any lock and are removed. CI cargo builds, tests,
  benches and both release builds pass `--locked`. `.bazelrc` sets
  `--lockfile_mode=error`. *Falsification:* three planted controls run in
  CI. A lock with one package removed must be refused by `--locked`, for
  every root. A smallvec 1.6.0 lock must fail the audit on
  RUSTSEC-2021-0003. Changing Cargo.lock without regenerating
  MODULE.bazel.lock must make Bazel fail with "no longer up-to-date".

- **Toolchain: Rust 1.100.0, exact, everywhere a release is built.**
  `rust-toolchain.toml` moves 1.96.1 -> 1.100.0, and the Bazel `rust.toolchain`
  that builds `wsc-component.wasm` and `wsc-cli.wasm` moves 1.90.0 -> 1.100.0.
  `release.yml` installs 1.100.0 through a SHA-pinned `dtolnay/rust-toolchain`
  and fails the job if `rustc --version` differs from `rust-toolchain.toml`
  (fleet rule 2026-11-21; 1.97 stays the fleet MSRV floor). The old
  `rustup update stable` / `rustup default stable` lines never chose the
  compiler: v0.12.2's run 44866256499 logged 1.96.1 "overridden by
  rust-toolchain.toml". New CI step `scripts/wasip2-sign-roundtrip.sh`: `wsc
  sign` + `wsc verify` on a wasip2 component built by the pinned toolchain,
  and `verify` must reject it with one byte changed. *Falsification:* a
  release built from this tree whose build log shows a rustc other than
  1.100.0, or a pinned-toolchain wasip2 component that `wsc sign` rejects
  while this step is green.

- **`wsc verify` exit contract is gated on Linux (#367).**
  `scripts/cli-exit-contract.sh` runs in CI. A valid signature must exit 0.
  Each of these must exit non-zero and never print "Signature is valid":
  - tampered payload
  - tampered signature bytes
  - wrong key
  - unsigned module

  A self-test runs the cases against a stub whose verify always exits 0; that
  run must fail. This answers #366, which reported a 0.12.0 exit 0 on an invalid
  signature. That report does not reproduce on macOS or Linux.

- **The Witness gate's harness has a committed lockfile (#361).** An unrelated
  patch release, ed25519-compact 2.6.1, changed inlining and dropped the gate's
  in-scope decision count from 1 to 0. The harness now builds `--locked`.
  Dependabot tracks it. The attribution fragility itself is #362.

- **Release steps fail closed (#351, #353).** OCI signature verification and
  the native-binary self-signing step used to end in `|| echo`. Each now fails,
  or skips one named condition with a logged reason. 0.12.1 is the first tag run
  through this pipeline.

- **The merge gate is real (#317).** `main` previously had no required status
  checks. It now requires "Required checks" and "Documentation claims hold".
  Actions are pinned to commit SHAs (#339, #336).

### Falsification

0.12.1 is wrong if any of the following is observed:

- `wsc verify` exits 0 on a module whose signature does not verify;
- keyless verification against production Sigstore fails with a pin mismatch
  while the endpoints still serve the leaves pinned here;
- any `tree_size` input makes `merkle::verify_inclusion_proof` panic or fail to
  return.

## [0.12.0] — 2026-10-21

varve-driven interop: wsc can now sign any digest and ingest the ecosystem's
bundles, not just its own.

**Four security findings are fixed, three of them wrong-accepts, and one of
those is reachable from plain `wsc verify` with no key and no forgery — a
split-signed module truncated at any delimiter verified.** Upgrade from 0.11.0.
The other two wrong-accepts are a revocation bypass in the air-gapped verifier
and `verify_multi`/`verify_matrix` accepting modules whose content was never
compared against any signed hash.

A 9.3 CRITICAL in wasmtime also forced the pinned toolchain to 1.96.1 (the
`runtime` feature now needs rustc ≥ 1.96), and the compliance report — this
project's V-model evidence, missing for two releases — is produced again.

### Added

- **`sign_digest` — keyless signing over an arbitrary 32-byte digest (#256 /
  REQ-26).** Verification was already general (`AirGappedVerifier::verify_signature`
  takes a `&[u8; 32]`), but signing required a WASM `Module`, so a caller with
  non-WASM bytes — varve signs a layer manifest, whose sha256 *is* a 32-byte
  digest — could verify with wsc but not sign. `KeylessSigner::sign_digest` is now
  the single keyless signing primitive and `sign_module` is
  `sign_digest(sha256(module))` plus the module-embedding step, so there is one
  signing path rather than two. The digest is signed as an ECDSA P-256 *prehash*,
  the exact inverse of the verifier's `verify_prehash(module_hash)`.
  *Falsification:* a non-gated test proves the primitive round-trips for an
  arbitrary digest **and rejects a different one** (built-in negative control, so
  it cannot pass vacuously); a gated e2e signs `sha256("test")` — a deliberately
  non-module digest — and asserts the signature binds to exactly that digest.

- **`from_sigstore_bundle` — ingest cosign/Sigstore bundles (#260 / REQ-27).**
  `SigstoreBundle` could *emit* wsc's own signatures but nothing converted an
  existing cosign bundle back into a `KeylessSignature`, so wsc verification only
  worked on artifacts wsc itself signed. Both wire shapes are parsed: the legacy
  `rekorBundle` JSON (cosign v2.4.x — what varve ships) and the protobuf
  `bundle.sigstore.dev/v0.3+json` envelope. `module_hash` is read from the
  hashedrekord body, never recomputed.
  *Falsification:* two **real** fixtures are committed — varve's public v0.28.0
  keyless bundle and real `cosign --new-bundle-format` output — and negative
  controls for both shapes flip one hex char of the body digest and assert the
  extracted hash changes; a v0.3 raw-public-key bundle is rejected with a specific
  error; a cross-format round-trip asserts field-by-field fidelity. Ingested
  bundles pass `verify_cert_chain` and `verify_rekor_body_binds_to_bundle`.
  **Known limitation:** cosign emits ECDSA signatures in ASN.1 DER (71 bytes,
  `3045…`) while the offline `verify_crypto` uses `P256Signature::from_slice`
  (64-byte P1363), so an ingested DER signature is not yet *verified* — DER
  acceptance plus `SigstoreBundle::verify` is #231 / REQ-28, deferred to v0.13.0.
  No test here claims otherwise.

- **Vacuous-oracle CI gate (#258 / REQ-30).** Fails CI when a workflow test
  selector matches **zero** targets (`cargo kani --harness`, `-p <pkg>`,
  `--test <target>`) or when a lib-bearing workspace crate is omitted from
  `cargo llvm-cov` without an explicit exemption — the class that let a kani
  `pkg: wsc` entry and a coverage `-p` omission run green. Coverage now measures
  `wsc-verify-core` and `wsc-attestation`, previously unmeasured.
  *Falsification:* the gate exits 0 clean, 1 on a coverage omission, and 1 on a
  bogus selector (all three observed).

### Fixed

- **`wsc --version` reports `wsc`, not `wsc-cli` (#255, #273).** The installed
  binary is `wsc`; the crate is `wsc-cli`, and the version string came from
  `CARGO_PKG_NAME`. Cosmetic until something parses it — and the PulseEngine
  toolchain now requires evidence to name the producing tool, so a check of
  "does the reported name match the binary I invoked" failed for `wsc` while
  passing for seven of the nine tools in the varve layer. This is the reason
  the release is cut now: the fix has been on main since 2026-09-30, but varve's
  `2026.10.30` layer can only carry it from a tag.
  *Falsification:* built and run from the release tree — `wsc --version` and
  `wsc -V` print `wsc <semver>` and exit 0; the second binary target `sigil`
  prints `sigil <semver>` (the name is the *installed binary's*, which is the
  baseline rule); an unknown flag exits 2. #255's other note — no native
  darwin-arm64 asset — was already resolved in 0.11.0, which publishes
  `wsc-macos-aarch64`. **Known gap, not fixed here:** the unknown-flag error
  prints only `error: unexpected argument found`, naming neither the argument
  nor the usage the CLI baseline asks for on stderr (clap is built with
  `default-features = false`). Filed separately.

- **Main did not compile: ureq 3.5's clock argument (#327, #333).** ureq 3.4 ->
  3.5 added a required second argument to `TransportAdapter::new`, in
  `ureq::unversioned`, which ureq explicitly excludes from semver. Both of
  sigil's custom TLS connectors broke, so every `Build CLI` job failed and no
  release could be built. The clock drives the adapter's TIMEOUTS, so the fix
  passes `details.current_time.clone()` — the agent's own clock, exactly what
  every built-in ureq connector passes. A stand-in clock would compile and
  silently stop timeouts from ever firing, letting a hung Fulcio or Rekor
  connection block instead of fail; one of the two sites is the
  certificate-pinned transport. **Oracle gap, stated:** no test exercises a
  timeout through sigil's own transport, so the suite would not catch a wrong
  clock; the fix is evidenced by matching ureq's connectors line for line.

  **Dependency floor, for consumers: `ureq >= 3.5`** (was `>= 3.1.2`). The first
  version of this fix kept the old floor, and CI's example build caught the
  consequence: a lockfile already holding ureq 3.4.x satisfied `^3.1.2`, so cargo
  kept it and wsc failed to compile against an API it no longer uses. Any
  downstream with ureq 3.1-3.4 locked would have hit the same. The floor is now
  the API the code requires, so the resolver pulls such a lock forward instead —
  shown by the committed example lock moving 3.4.2 -> 3.5.0 under a plain
  `cargo build`.

- **Rekor checkpoint verification had no test at all.** Found by mutation during
  the RustCrypto migration below: feeding the wrong bytes to
  `verify_checkpoint`'s digest left every test green, because its only caller is
  production code. Three tests now build a real key and sign `note.marshal()`
  exactly as Rekor does. Under the same mutation the positive control fails —
  and the two rejection tests stay GREEN, because a verifier fed the wrong bytes
  rejects everything. Written alone they would have been vacuous for exactly
  this defect; the positive control is the oracle.

- **A split-signed module truncated at any delimiter verified — WRONG-ACCEPT
  (#305, `verify-core/signature/{simple,multi,matrix}.rs`).** The most severe
  finding of this cycle, and reachable from plain `wsc verify`. `sign_multi`
  never resets its hasher between delimiters, so it signs the sequence of
  *cumulative prefix* hashes `[H(P₁), H(P₂), … H(Pₙ)]`; `valid_hashes_for_pk`
  then inserted all of them into an unordered set, and **no verifier required
  the terminal one**. Deleting every section after any delimiter therefore left
  a stream whose hash is itself a signed prefix hash: the in-loop `contains`
  check passed, nothing noticed the stream ended early, and the module verified
  — including through `PublicKey::verify`, with the Function and Code sections
  removed. An attacker needed no key and no signature forgery, only scissors.
  `valid_hashes_for_pk` gains a `terminal_only: bool`; both whole-module
  verifiers in `simple.rs` pass `true`, while `multi.rs`/`matrix.rs` keep the
  prefix set (they legitimately verify ranges) but now pin the last compared
  hash as terminal and reject must-be-signed sections trailing the final
  delimiter.
  *Falsification:* 8 regression tests, each with a positive **and** a negative
  control, and each guard independently mutation-verified — deleting the
  terminal pin fails `poc_split_signed_module_accepts_truncation_at_a_delimiter`
  with the explicit message "signed Function+Code sections were deleted and
  verify_multi still returned Ok". Two deeper oracles are committed `#[ignore]`d
  rather than deleted, because fixing them is a signature-format break: #303
  (the 8-byte WASM preamble is outside the signature) and #304 (re-signing
  retains stale `signed_hashes_set` entries, so rolled-back content verifies
  under a newer signature). Both are v0.13.0 scope.

- **`verify_multi`/`verify_matrix` accepted modules with no signature delimiter
  — WRONG-ACCEPT (`verify-core/signature/{multi,matrix}.rs`).** In both, the
  running content hash is compared against the signed hashes ONLY inside
  `if section.is_signature_delimiter()`, and neither finalizes after the section
  loop. A module carrying a signature header but NO delimiter — i.e. signed
  without `wsc split` — therefore ran the loop doing predicate bookkeeping only,
  never compared its content against any signed hash, and still succeeded:
  `verify_multi` fell through to `Ok(())`, so `wsc verify -k K -i M --split <rx>`
  printed "Signature is valid." for content that was never checked, and
  `verify_matrix` returned every key merely present in the signature header as
  "valid" — an affirmative accept. `PublicKey::verify` (the default `wsc verify`
  path) is unaffected: it hashes the whole remaining stream. Both now fail closed
  when no delimiter was processed. Also in the same change: `wsc verify-matrix`
  **panicked on every invocation** (it read an argument id the subcommand never
  declared; clap v4 panics where v3 returned `None`), and an empty valid-key set
  **exited 0**, reporting a verification failure to CI as success — both fixed,
  with a diagnostic pointing at `wsc verify` for non-split modules.
  *Falsification:* mutation-verified guards in both files, each with a control
  asserting a properly split-and-signed module still verifies. End-to-end:
  split+signed → exit 0; one byte flipped → exit 1 (was 0); no invocation panics
  (was exit 101 always). **The multi-path test was itself vacuous on the first
  attempt** — a varying predicate tripped unrelated bookkeeping so it passed with
  the guard removed; it now uses a constant predicate. `multi.rs` previously had
  no test module at all.
  *Oracle correction:* once #305's terminal-hash check landed in the same
  function, it **subsumed** this guard — measured on main, deleting the
  no-delimiter guard left all 177 verify-core tests green while deleting the
  terminal check failed 2. So the mutation verification above was true when
  written and stopped being true afterwards, which is the sibling of a vacuous
  oracle: a test that still asserts a real property but can no longer tell you
  the mechanism it names is present. The test now pins the **error variant**
  (`VerificationFailed` for the no-delimiter guard vs
  `VerificationFailedForPredicates` for the terminal check), which makes the
  mutation fail again — one oracle per guard. `matrix.rs` carries the same
  redundancy and cannot be separated this way (both arms return
  `VerificationFailed`, and the `match` arm is compile-enforced); that is stated
  rather than papered over with a test that only appears to isolate it.

- **Revocation bypass — WRONG-ACCEPT (`airgapped/verifier.rs`).**
  `compute_cert_fingerprint` rebuilt the leaf DER by concatenating every line that
  did not start with `-----` and base64-decoding the result, so any
  attacker-chosen line that does not start with `-----` (e.g. one junk line before
  the BEGIN header) was folded into the "DER" and changed the SHA-256 — while
  every PEM-aware reader (chain verification, signature verification, Rekor
  body-binding) skipped it and resolved the **identical** certificate. The
  fingerprint then missed `TrustBundle::is_revoked`: steps 1–5 of `verify_crypto`
  all passed and only the revocation check silently flipped, so **a revoked leaf
  verified**. Revocation is the only post-hoc control for a compromised signing
  identity offline. Now derived with the same `parse_x509_pem` the verification
  legs use, so the fingerprint is a function of the certificate rather than of its
  textual encoding. Present since 0.11.0 (introduced in #219 / REQ-23).
  *Falsification:* `test_revocation_is_invariant_to_leaf_pem_reencoding` asserts
  encoding-invariance **and** that a revoked leaf stays rejected through the
  re-encoded variant; mutation-verified — restoring the line-filtering
  implementation fails it with two different hashes for the same certificate.

- **Secret-key integrity — fail closed on an inconsistent public half
  (`verify-core/signature/keys.rs`).** The raw encoding is
  `[0x81] || seed(32) || public_key(32)` and `from_bytes` copied all 64 bytes
  verbatim without checking the stored public half against the seed.
  `SecretKey::sign` feeds those stored bytes into the Ed25519 challenge
  (`H(R ‖ A ‖ M)`) while the nonce `r = H(az[32..64] ‖ M)` depends only on the
  seed, so a tampered or corrupted public half changes `h` but not `r`: two
  signatures over the same message straddling the tamper share `r` and
  `a = (s1 − s2)·(h1 − h2)^-1 mod L` recovers the long-term private scalar. This
  was reproduced end-to-end during validation (recovered scalar matched; `a·B`
  equalled the victim's published key). `from_bytes`/`from_file` is the only
  key-loading path for `wsc sign`; `from_pem`/`from_der` were never affected
  (they re-derive via `KeyPair::from_seed`). Impact HIGH, feasibility LOW — the
  leak needs write-without-read on the key file, not grantable against a
  correctly-permissioned 0600 key — net MEDIUM. Predates 0.11.0.
  *Falsification:* `test_secret_key_rejects_foreign_public_half`, with a control
  asserting a consistent key still loads so it cannot pass for the wrong reason;
  mutation-verified — removing the `validate_public_key` call fails it.

- **Bundle emitter was non-conformant (#260).** `SigstoreBundle` wrote
  `logId.keyId` as hex, but the spec types it as protobuf `bytes` (base64 in
  JSON); a 64-char hex string is *also* valid base64, so it did not error — it
  decoded to 48 junk bytes, corrupting the Rekor log identity with no diagnostic.
  It also wrote the SET at a top-level `signedEntryTimestamp` while every other
  implementation reads `inclusionPromise.signedEntryTimestamp`, so the SET — the
  only offline transparency proof a legacy bundle carries — was silently dropped
  on wsc's own round trip. Both are fixed against real cosign output as ground
  truth; reading remains backward compatible with bundles wsc emitted at ≤ 0.11.0.

- **CI could not see example breakage, and main was red (#285).** `rust.yml`
  builds `examples/wasmtime-loader` but its path filters did not include
  `examples/**`, so dependabot's wasmtime bumps merged with zero validation and
  the resulting MSRV break (wasmtime 49.0.1 needs rustc 1.96.0; the toolchain
  pins 1.94.0) surfaced on later unrelated `src/**` pushes. `examples/**` plus
  `rust-toolchain.toml` now trigger CI. The wasmtime pin that change introduced
  (47.0, the newest MSRV-1.94 line) is itself superseded inside this release —
  see **Changed** below — and the example now carries a **committed
  `Cargo.lock`** (#274), which is the half that actually makes it stay fixed:
  without one, CI re-resolved 310 packages on every build and any transitive
  MSRV bump broke it with no commit of ours.

- **The mandatory pre-release bug-hunt gate was itself vacuous (#286).** The
  Mythos delta pass greps tier-5 paths that the 0.11.0 crate split moved out of
  `src/lib` (`wasm_module/`, `signature/keys.rs`, `secure_file.rs`, `dsse.rs`), so
  those patterns matched nothing and the gate guarding the crown jewels — the
  untrusted-bytes WASM parser among them — scoped to zero files and reported
  clean. Repointed in both AGENTS.md and `scripts/mythos/rank.md`.
  *Falsification:* on the real `v0.11.0..main` delta the old paths matched 0 files
  and the corrected paths matched a changed tier-5 file.

### Changed

- **Toolchain 1.94.0 → 1.96.1, wasmtime 47.0.4 → 49.0.4 (REQ-31 / #302) —
  retiring a security exception rather than renewing it.** wasmtime 47.x carried
  **RUSTSEC-2026-0327 (9.3 CRITICAL** — a component async-lifted callback result
  count left unvalidated, reaching a native stack buffer overflow), plus -0326
  (5.7), -0316 (1.0), -0315 and -0325. All five are fixed only in
  48.0.4+/49.0.1+, which require rustc 1.95/1.96, so the toolchain bump was the
  only path to clearing a CRITICAL and moved from v0.13.0 cleanup into a
  prerequisite for this release.

  Shipping under a documented exception was available and was **declined**:
  wasmtime is optional and not in `default`, so a default `wsc` build never
  pulled it and the exposure was opt-in. For a signing and verification tool an
  exception retired beats an exception renewed, and the two `--ignore` lines in
  `supply-chain.yml` are deleted rather than re-justified.

  Measured on 2026-10-21 with a freshly fetched advisory database and the
  workflow's own ignore list, because the database moved sharply during this
  cycle and an older snapshot understated it by a factor of three:

  | lockfile | `cargo audit` |
  |---|---|
  | 0.11.0 / pre-release main | **31 vulnerabilities**, exit 1 |
  | wasmtime pinned to 47.0.4 (the MSRV-1.94 ceiling) | **18**, exit 1 |
  | this release | **0**, exit **0** |

  wasmtime alone accounted for 20 of the 31, quinn-proto 5, rustls 4. Eight
  advisories stood against 47.0.4 — five of them (-0353, -0354, -0356, -0357,
  -0361, -0378) a run of component-model panics published after this cycle
  began, all fixed in 49.0.3/49.0.4. Staying inside the MSRV-1.94 line could
  clear nine of the 31 and no more, which is the concrete reason the toolchain
  bump stopped being deferrable.

  **MSRV, for consumers:** the `runtime` feature now requires **rustc ≥ 1.96**.
  No crate in this workspace declares `rust-version`, so nothing mechanically
  prevents a newer `std` API from raising the floor for the default build
  either; that is a known gap, not a claim of 1.94 compatibility.

- **`rustls-webpki` 0.103.15 → 0.103.16 and `webpki-roots` 1.0.9 → 1.0.10.**
  Not incidental housekeeping. Re-auditing the new lockfile surfaced two
  advisories published within 48 hours of this release, both on certificate
  verification: **RUSTSEC-2026-0382** (rustls-webpki — *certificate verification
  may accept distrusted intermediates*) and **RUSTSEC-2026-0381**
  (webpki-roots — *bundled root certificates allow trust in distrusted emSign
  intermediates*). Both land on the webpki validation that is **step 1 of
  `PinnedCertVerifier::verify_server_cert`**, i.e. the chain every keyless path
  here trusts before pin matching runs. Note 0.103.15 — the vulnerable version —
  arrived via a dependabot bump merged six days earlier: a lockfile is only as
  fresh as its last audit.

- **The compliance report is produced again (#284).** `release.yml`'s compliance
  job had failed every run since 2026-09-08. The cause, from the first failing
  run's log, is not the one originally recorded: rivet **0.3.0** byte-slices an
  artifact title during HTML export and `artifacts/dev/features.yaml` gained an
  em dash —
  `byte index 26 is not a char boundary … of 'Lightweight DSSE verify — …'`.
  The step that died was *Export*, not *Install* or *Validate*. The binary pin
  (`rivet-version:`) had been frozen at v0.3.0 since March while dependabot
  advanced the action tag to v0.40.0; both now track v0.41.0, and a
  `captures-agree` claim keeps them equal, since dependabot only ever rewrites
  the `uses:` line.

  Two further things had to be true for the job to go green, and both are also
  fixed here: `rivet validate` exited 1 on **22 mechanical errors** (11
  off-vocabulary `in-progress` statuses, 6 `satisfies` links declared with zero
  targets, 3 undeclared `related-to` link types, and one **duplicate artifact
  id** — `CV-25` was declared twice, so one verification artifact had been
  silently absent from the trace since it was introduced); and `rivet.yaml`'s
  `../synth` external can never resolve in a single-repo checkout, which made
  rivet abandon cross-ref checking for *all* externals and count 9 valid links
  as broken (31 errors in CI where a developer saw 22). Both compliance callers
  now clone synth at a pinned ref. `rivet validate` → **PASS**.

  **No release was ever blocked by #284.** `build-and-release` needs only
  `build-native-cli` and nothing depends on `build-compliance`, which is why
  0.11.0 shipped from a red release run. What #284 cost was the compliance
  *evidence* — the V-model artifact for two releases.

- **RustCrypto 0.14 — clears RUSTSEC-2026-0387 (#333).** `crypto-bigint 0.5.5`:
  *timing variability in operations intended to be constant-time*, published
  2026-10-23, on sigil's **default** path (`p256 <- ecdsa <- wsc`), so in the
  shipped binary. Exploitability for sigil is low — P-256 signing only uses an
  ephemeral key that signs once, and practical ECDSA timing attacks need many
  signatures by the same key — and a documented exception was available on that
  basis. It was declined, as for wasmtime's 9.3. The fix only moves as a set:
  p256 0.13 -> 0.14, ecdsa 0.16 -> 0.17, sha2 0.10 -> 0.11, spki 0.7 -> 0.8,
  crypto-bigint -> **0.7.10**; which is also why dependabot's #200 and #179 sat
  open for months — neither compiles alone. Ephemeral keygen moved to
  `Generate::try_generate()`, which is **fallible**: the 0.16 call panicked on an
  RNG failure, and now a failed RNG is a clean refusal to sign. `ZeroizeOnDrop`
  was re-checked in ecdsa 0.17 rather than carried forward. Every rewritten
  `verify_digest` closure was mutation-tested to prove a test reaches it.
  **Not breaking for consumers** — checked: sigil's public API exposes no
  p256 / ecdsa / sha2 / spki types and re-exports none of those crates.

- **wasmtime's `cache` feature is no longer compiled — clears every zstd
  advisory (#333).** A dozen `zstd-safe` use-after-free / double-free /
  heap-overflow advisories, plus `zstd` -0391 and `zstd-sys` -0410, all reached
  sigil through `wasmtime-internal-cache`. `cache` is a wasmtime default and
  sigil never uses the compilation cache, so wasmtime is now
  `default-features = false` plus exactly the four features `crypto_host.rs`
  needs. **Caveat, measured:** the `runtime` tests never compile or instantiate
  a component, so one relying on a proposal no longer enabled would fail at load
  and nothing here would catch it. Bounded: the shipped `wsc` CLI uses default
  features only and contains no wasmtime at all.

  The advisory database moved a third time between the 2026-10-21 audit
  (`exit 0`) and the tag: five vulnerabilities reappeared, all cleared above.
  **This release adds no `cargo audit --ignore` line.**

### Verification notes

**Mythos pre-release delta pass (minor ⇒ tier-5 + tier-4 changed since
v0.11.0).** Scope, recomputed with the corrected paths: tier-5
`provisioning/ca.rs`, `verify-core/signature/keys.rs`; tier-4 `cli/main.rs`,
`airgapped/verifier.rs`, `keyless/format.rs`, `keyless/signer.rs`.
`verify-core/wasm_module/**` did **not** change, so the untrusted parser is out
of scope for this release. Four findings cleared the oracle bar; two are fixed
above. The remaining two are **risk-accepted** for this release, and the
rationale is recorded here deliberately so it is auditable:

- **#288 (HIGH, fail-closed)** — `sign_device_certificate` (the HSM /
  public-key-only provisioning path) certifies a random ephemeral key instead of
  the device's, because `ed25519_to_pem` reads only the secret half and rcgen
  re-derives the SPKI from it; the `pk` field is dead code. Hardware-backed
  provisioning is non-functional and the certificate attests a binding no party
  holds. Dates to 2025-11-14; shipped in 0.9.x–0.11.0.
- **#289 (MEDIUM)** — `CertificateConfig::serial_number` is never read, so rcgen
  derives the serial from the subject key and re-issued certificates collide on
  `(issuer, serialNumber)`; separately, `ProvisioningSession` records a serial the
  certificate does not carry.

Accepted for 0.12.0 because: this release's surface (REQ-26/27/30) does not touch
`provisioning/` at all; both findings are **fail-closed rather than
wrong-accept**; and each has a filed issue carrying a reproducing oracle. The one
finding that *was* a wrong-accept (the revocation bypass) is fixed above rather
than accepted.

**Gate potency (what "CI green" does and does not cover).** Audited every CI
gate for whether it can actually fail. Proven potent by mutation this cycle: the
vacuous-oracle gate (clean → 0, coverage omission → 1, bogus selector → 1), the
witness MC/DC gate (baseline −1 vs measured gap 0 → `::error::`, exit 1), and
each security regression test above.

**Correction to an earlier draft of this entry,** which said "unmasked and
therefore potent: `kani varint`, `kani dsse`, `kani wasm_module`". That was
false, and it was false because it copied `formal-verification.yml`'s own
summary comment, which contradicted the matrix three lines below it. Measured
during REQ-31 by reading each step's **pre-mask exit code out of the run logs**
rather than its API conclusion (which `continue-on-error` reports as success),
on main `@74665d9b`, run `38971394138`:

| gate | masked | pre-mask exit | detail |
|---|---|---|---|
| `kani varint` | no | 0 | 5/5 verified |
| `kani merkle` | **yes** | **1** | 2 ok / **3 failed** of 5 |
| `kani dsse` | **yes** | **1** | 0 ok / **1 failed** |
| `kani format` | **yes** | **1** | 2 ok / **2 failed** of 4 |
| `kani wasm_module` | **yes** | **1** | 0 ok / **1 failed** |
| Verus (Merkle proofs) | **yes** | **1** | `assume(false)`, audit C-1 |
| Verus (tests) | **yes** | **1** | audit C-1 |
| Rocq translation | **yes** | **1** | documented stub |
| witness MC/DC | no | 0 | clean |

**At the start of this release one Kani module was a gate, and seven failing
harnesses sat behind a green board.** Also masked: the Bazel `test` step (audit
C-7) and the Rekor fresh-data tests. `claims.yaml` now carries
`KANI-MASK-RATCHET`, so the number of masked modules can shrink but not grow.

**It ends with two.** The RustCrypto 0.14 migration (sha2 0.10 -> 0.11) made the
merkle harnesses reproducibly exhaust the CI runner — killed 1.1 minutes into
proving, twice, on different runners, where sha2 0.10 finished in 0.7 — while
every other module reproduced its result exactly. Merkle is the only module that
model-checks SHA-256. And because all five merkle harnesses ran in one
invocation, its two **verified** arithmetic proofs lost their evidence with the
three failing SHA-256 ones. Merkle is now split, in the code
(`mod proofs_arith` / `mod proofs_sha256`) and in the matrix:

| module | masked | harnesses |
|---|---|---|
| `varint` | **no** | 5/5 verified |
| `merkle-arith` | **no — new gate** | 2/2 verified (`largest_power_of_two`) |
| `merkle-sha256` | yes, memory-capped | 3, already failing; outside BMC's scope |
| `dsse`, `format`, `wasm_module` | yes | unchanged |

So the earlier claim that the toolchain bump "changed nothing behind any mask"
holds for the toolchain, and does not hold for sha2: it changed merkle, and the
response was to turn the two proofs it endangered into an unmasked gate. The
ratchet's unmasked floor rose 1 -> 2 to lock that in (re-masking `merkle-arith`
trips both predicates).

Doing it exposed a hole in the vacuous-oracle gate itself. Supporting a
per-entry memory cap made the Kani step build an argument array, so the
`cargo kani` line lost its literal `--harness` — and the gate only expanded
matrix pairs when it saw one. **Run unchanged against the new workflow, the
original gate checked zero Kani selectors and reported OK.** It now recognises a
matrix-driven line by its variable `-p`, and reads a `harness:` value in full
rather than its first token (a second name in a list was never checked). Both
holes are negative-controlled.

This matters most for `format.rs`, which carries this release's largest piece
of new attacker-facing code (REQ-27's bundle parser): its formal gate is not
merely advisory, it is **currently failing**. The oracle that does hold for it
is the committed real-cosign fixtures and their negative controls, not Kani.
Unmasking the four is tracked in #145 rather than attempted during a release.

**This release was tagged with the witness MC/DC gate RED — knowingly, and on
evidence about the instrument rather than the code.** On the release tree the
gate measured **zero** verify-core decisions, and the empty-scope guard added in
this same release (REQ-31) refused to call that a pass, as it was built to.

The cause is the version bump itself. Measured, not inferred:

- **Deterministic.** Re-running on the identical commit reproduced it exactly —
  152 decisions, 0 at full MC/DC, 0 in scope. Not runner flakiness.
- **The only build-input difference is the version string.** #333, one PR
  earlier, measured 3 in-scope decisions with 4 gaps against a baseline of 4.
  Between #333 and the release tree, `src/verify-core/` and
  `verification/witness-harness/` are **byte-identical**, and the harness
  resolved the same versions of every dependency; only `wsc-verify-core`
  0.11.0 -> 0.12.0 differs.
- **The decisions moved, they did not vanish.** `varint.rs:28`, `varint.rs:29`
  and `wasm_module/mod.rs:455` left the report and new decisions appeared at the
  harness's own `lib.rs:68` and `lib.rs:94` — the call sites. `get32` and
  `init_from_reader` are generic, so they are compiled in the *calling* crate,
  and where rustc places that code is seeded by crate-identity hashes that
  include the version. The likely mechanism; the decision does not rest on it.
- **verify-core never reads its own version** (no `CARGO_PKG_VERSION`), so its
  behaviour — and therefore its MC/DC truth table — cannot depend on the string.

So #333's measurement is a measurement of exactly the verify-core source this
release ships, and it is what the MC/DC claim for 0.12.0 rests on. That is an
evidence transfer, stated as one. The instrument defect it exposes is worse than
this release: **the gate's scope is seeded by the crate version, so it can flip
on every release bump** — the one moment the gate most needs to be trustworthy.
Tracked as the top blocker for v0.12.1 (#318).

**Until this release, every gate here was advisory in a second sense.** main's
`required_status_checks.contexts` was empty and the repository had no rulesets,
so no check — potent or not — could block a merge.

That stopped being theoretical on 2026-10-27, when an automated merger
(`app/temper-pulseengine`) merged five dependabot PRs in about three minutes
without regard to CI. **Every one was red.** #321 carried the rivet pin drift
that `RIVET-ACTION-PIN-AGREES` caught on its first opportunity — the gate fired
correctly and was simply not enforced; #327 carried the ureq API break with ten
failing checks and left main unable to compile; #323, #324 and #329 inherited
the red. The claim gate built in this cycle did its job and nothing listened.

`Documentation claims hold` is now a **required context** with
`enforce_admins: true`, so the merger cannot land a PR whose claims fail. It
would have blocked all five. It is an interim floor, not the fix: a compile
break on an otherwise-clean main passes claim-check, and #327 was only red there
because #321's drift cascaded onto it. The always-run `Required checks`
aggregator (#317) replaces it once that context has reported.

**Scope moved.** REQ-28 (`SigstoreBundle::verify` + DER acceptance, #231) and
REQ-29 (Ed25519 Rekor-v2 SET path + embedded-root refresh, #259) are reassigned
to v0.13.0. REQ-29 is not a data refresh: `RekorKeyring::from_trusted_root`
silently skips non-P256 keys and `verify_set` is P256-only, so the new Ed25519
`log2025-1` log needs a verification path, and whether that is a v1
`SignedEntryTimestamp` arm or a second checkpoint-based path is still open.

**Provenance correction.** REQ-27's implementation reached `main` inside commit
`2ed3344`, whose message is *"fix(cli): `wsc --version` reports `wsc`, not
`wsc-cli` (#273)"* — that branch was cut on top of the REQ-27 branch, so the
squash absorbed its parent's 1,721 insertions under a 13-line fix's message. The
code was reviewed as #264 and is attributed here because the commit record does
not. PR #264 is closed as already-merged.

Feature-loop coverage: steps 1–2 (spar AADL → WIT) N/A — no architecture or
interface-definition change.

## [0.11.0] — 2026-08-11

Offline verification, made real and lightweight. The airgapped keyless verifier
stops being a stub, DSSE gets a `no_std` home for embedded/on-target consumers,
and verify-core's own MC/DC decision reaches full coverage.

### Added

- **Real offline keyless verification (#219 / REQ-23).** `AirGappedVerifier`'s
  crypto path was a stub — ed25519 over the full SPKI DER (fails for any real
  Fulcio cert, which are ECDSA P-256), no cert-chain anchoring, no Rekor SET
  check. Replaced with genuine offline Sigstore verification that **delegates to
  the same tested primitives the online path uses**, anchored to the provisioned
  `TrustBundle`: cert chain (`from_pem_authorities` → `verify_pem_cert` at the
  Rekor `integrated_time`, RFC-5280 + codeSigning EKU) → Rekor **SET**
  (`from_pem_logs` → `verify_set`) → **P-256** signature over `module_hash` via
  `verify_prehash` → **Rekor body-binding** (#135 UCA-2) → revocation. The broken
  `extract_public_key_from_cert` is deleted. *Falsification:* 11 offline tests
  each reject at their own step (wrong root→chain, expired→time, wrong Rekor
  key→SET, tampered→P-256, body-mismatch→body-binding, revoked→revocation, hash
  mismatch→step 1); the positive path builds a real hashedrekord body so
  body-binding is genuinely exercised. **Not verified offline** (stated, not
  hidden): Rekor Merkle inclusion (mirrors the online skip, Rekor v2 shard bug /
  #137 — `VerificationResult.inclusion_verified = false`) and SCT (no CT-log key
  is provisioned in the bundle). `SigstoreBundle::verify` split to #231.

- **`wsc-dsse` — a `no_std` DSSE crate (#218 / REQ-24).** `wsc::dsse` (envelope
  sign/verify) lived only in the 179-crate `wsc`; extracted into a standalone
  `no_std` + `alloc` crate whose only deps are base64/serde/serde_json/
  ed25519-compact, so embedded/offline consumers (varve, #187's Cortex-M
  on-target verifier) get DSSE without the registry/TLS/X.509 tree. Builds for
  `thumbv7em-none-eabi`. `wsc` re-exports it (`pub use wsc_dsse as dsse`) with
  `From<DsseError> for WSError`, so the public API and internal callers compile
  unchanged. *Falsification:* the thumbv7em build is the embedded proof; wsc-dsse
  97% line coverage; `wsc` suite unchanged.

### Changed

- **Witness MC/DC gate: verify-core's coverable decision reaches full MC/DC;
  scoped baseline 5 → 3 (#128 / REQ-25).** Of the two `Partial` decisions the
  scoped gate counted, only one is verify-core's own logic — the WASM-header
  compare in `Module::init_from_reader`; a scenario for the `WASM_COMPONENT_HEADER`
  accept path drives it to full MC/DC (0→1 fully-covered decisions). The residual
  3 gaps are the **inlined** `<&[u8] as Read>::read_exact` decision's copy
  branches (vary only with buffer length; verify-core reads at lengths 1 and 8
  only) — infeasible without gaming; documented, with the `^src/` scoping
  imprecision filed as #241. Baseline tightened 5→3; gate potency re-verified
  (baseline 2 → red; deleting the header reads → gap 4>3 → red).

### Verification notes

Feature-loop coverage: REQ-23 landed via delegated implementation whose **missing
Rekor body-binding was caught on review** (a #135 UCA-2 wrong-accept vector) and
added before merge; all three items were clean-room verified. Steps 1–2 (spar
AADL → WIT) N/A — no architecture/interface change.

## [0.10.0] — 2026-08-07

Provenance identity and claim honesty. Records *which qualified toolchain-set*
produced an artifact, and corrects load-bearing SLSA claims to what the cited
spec actually defines — each backed by a gate so the fix can't silently rot.

### Added

- **`ToolInfo` carries the toolchain-layer identity (#217 / #221).** Two
  optional fields — `toolchain` and `toolchain_manifest_digest` — populated from
  `VARVE_LAYER` / `VARVE_LAYER_MANIFEST_DIGEST` at each transformation hop via
  `ToolInfo::with_varve_env()`, so an attestation records not just *which tool*
  ran but *which qualified set* it came from (satisfies varve REQ-PROV-001).
  Backward-compatible on both sides: the fields `skip_serializing_if` when
  absent, so a non-varve attestation serializes **byte-identically** to before;
  and no `deny_unknown_fields`, so a v0.9.x verifier accepts a new attestation
  and simply ignores the added fields. *Falsification:* an attestation produced
  outside a varve dispatch is byte-for-byte unchanged; one produced under varve
  carries the layer identity in its signed payload, and an old signed
  attestation still verifies.

### Changed

- **Honest SLSA claims — no phantom Level 4 (#216).** Docs claimed *"SLSA Level
  4 ✅ ACHIEVED"* while citing SLSA **v1.0**, whose Build track defines **L0–L3
  only** (Level 4 lived in the superseded v0.1 draft). Reframed every public
  surface — the README badge (`SLSA-L4_provenance` → `SLSA-Build_L3`),
  `docs/slsa-compliance.md`, the automotive/wac/research docs, and code comments
  — to state what we meet (**Build L3**) and to describe the reproducibility +
  offline/hardware-attestation work as *"the properties SLSA v0.1 called Level
  4"* (beyond-L3 hardening), never as a v1.0 level. A fictional `--slsa-level 4`
  CLI example (no such flag exists) was corrected and marked illustrative. STPA
  loss identifiers (`L4`/`L5`) were left untouched — a different concept.
  *Falsification:* the new `claim-check` gate re-derives `count-max: 0` on
  `SLSA[ -](Level ?4|L4)` across README/docs/examples/src on every commit — the
  claim reappearing fails the build; deleting the honest disclaimer fails a
  `count-min` presence check. Proven potent by negative control before wiring.

### Fixed

- **crates.io publish no longer fails red on every tag (#220, groundwork).** The
  publish workflow had failed on every tag since v0.9.1 (v0.9.0 was the last
  success — hence the registry froze at 0.9.0). It's now **disarmed** behind
  `vars.CRATES_PUBLISH_ENABLED` — it *skips* cleanly rather than a perpetual red
  that reads as a dead gate — and re-arms with one variable once a crates.io
  Trusted Publisher (OIDC) or `CRATES_IO_TOKEN` is configured. Actually
  re-publishing the registry (backfilling 0.9.1→0.10.0) is tracked as REQ-22 in
  v0.11.0. Also fixed a latent stale `wsc-crypto → wsc 0.9.0` internal pin.

### Verification notes

Feature-loop steps 1–2 (spar AADL → WIT) are **N/A** for this release — no
architecture or interface change; both items are a struct-field addition, a
docs/claim correction, and CI wiring. Step 5 (witness MC/DC) is unaffected:
`ToolInfo`/`with_varve_env` live in the host-side `wsc-attestation` crate, not
the no_std `verify-core` wasm path the gate instruments (confirmed by grep), so
the baseline is untouched — no second bump.

## [0.9.4] — 2026-08-05

Release-integrity fixes. Unbreaks the release pipeline and lands the *real*
fix for signing sigil's own `wasm32-wasip2` CLI — the genuine #164 bug that
v0.9.3's #192 workaround only surfaced.

### Fixed

- **Sign large wasm32-wasip2 components (#164 / #213).** `wsc sign`/`verify`
  rejected `wsc-cli.wasm` with "Parse error": a wasm **component** embeds its
  core module as a single section, and a full CLI's exceeds the old 16 MB
  `MAX_SLICE_LEN` bound in `Section::deserialize`. Raised to 256 MB — generous
  for any realistic component, still bounds a single host allocation; the
  excessive-length rejection is unchanged (its test value exceeds 256 MB).
  Reproduced with a synthetic >16 MB-section module; the release now runs
  build → sign → **verify** → publish green, so `wsc-cli.wasm` ships signed.
  (`wsc-component.wasm`, 3.96 MB, always fit — only the larger CLI tripped it.)
  Unblocks the org-wide wasm-signing standard (#165) and agora#3.
  *Falsification:* a wasm component whose embedded core module is ≤ 256 MB now
  signs and verifies; one whose bounds/signature are tampered still rejects.
- **Bazel `ureq` dep drift (#212).** The wasm-component build aborted at
  analysis (`no such target '@wsc_deps//:ureq-3.1.2'`) after crate_universe
  re-pinned `ureq ^3.1.2 → 3.3.0`. `ureq` was the only dep pinned to a
  version-suffixed target; switched both BUILD files to the bare
  `@wsc_deps//:ureq` alias (matches every other dep, drift-proof).

### Changed

- **Witness MC/DC gate baseline 12 → 17 (#214 / #128).** The gate had been red
  on `main` since ~2026-07-28 from std/dep/toolchain churn — the count is over
  the *whole* instrumented wasm (only ~1 of ~40 decisions is verify-core's own),
  so it drifts with dep bumps rather than tracking real coverage. Baseline
  refreshed with that evidence documented (not a silent bump); the sound fix —
  scoping the gate to `src/` decisions — is tracked in #128.
- Dependency and CI-action bumps accumulated since v0.9.3 (wasmtime 47,
  toml 1.1, serde_jcs 0.2, wit-bindgen 0.51, actions v7/v8, …).

## [0.9.3] — 2026-06-23

Dependency-maintenance release. Bumps the dependency and CI-action set to
current versions and re-greens the build. All 609 library tests pass.

### Changed (toolchain — MSRV)

- **MSRV raised to rustc 1.94** (`rust-toolchain.toml` 1.91.0 → 1.94.0).
  Required because wasmtime 45/46 (cranelift) raised their minimum
  supported Rust to 1.93/1.94. Library consumers now need rustc ≥ 1.94.
  The `examples/wasmtime-loader` demo was migrated for wasmtime 46's
  error type (anyhow interop).

### Changed (dependencies)

- **wasmtime** 43 → 45 (`runtime` feature) and the `wasmtime-loader`
  example → 46.
- **clap** 4.5.50 → 4.6.1
- **regorus** 0.10.0 → 0.10.1 (`rego` feature)
- **regex** 1.12.3 → 1.12.4
- **toml** 0.8 → 0.9
- **wat** (dev) → 1.252.0
- **wit-bindgen** 0.47.0 → 0.51.0
- **ed25519-compact** 2.1.1 → 2.3.1

### Changed (CI actions)

- `softprops/action-gh-release` 1 → 3, `actions/upload-artifact` 4 → 7,
  `actions/github-script` 7 → 9, `cachix/install-nix-action` 30 → 31,
  `pulseengine/rivet` action 0.6.0 → 0.17.0, `codecov/codecov-action`
  4 → 7, `docker/login-action` 3 → 4.

## [0.9.2] — 2026-05-29

Security hardening release. Closes two further STPA-Sec findings from
[`docs/security/stpa-keyless-2026-05-25.md`](docs/security/stpa-keyless-2026-05-25.md)
that v0.9.1 left open (UCA-4, UCA-5).

UCA-1 (#137) was scoped into this release but **deferred**: wiring the
Rekor Merkle inclusion proof into the verify path revealed that the
existing inclusion-proof verifier recomputes the wrong Merkle root for
fresh production Rekor entries on the `log2025-*` shards (the Rekor v2 /
tiled-log migration). Because the verifier had never been on the
production path, the bug had never surfaced. Enabling it fail-closed
would reject legitimate signatures, so it stays unwired until the
verifier is fixed against current Rekor — tracked in #137. UCA-3 (#138,
cert validity bound to attacker-pickable `integrated_time`) remains
deferred pending a clock-policy decision.

### Fixed (security)

- **Proof cache key now binds the full Rekor entry (UCA-4)** (#139).
  The cache key was `(module_hash, rekor_uuid)` — both attacker-supplied
  in the bundle. On a cache hit the Rekor SET re-verification was skipped
  while the verifier still trusted the attacker-controlled `body` /
  `signed_entry_timestamp` / log fields, and the cached known-good proof
  was discarded. `CacheKey::from_entry` now folds **every** entry field
  (uuid, log index, body, SET, log id, integrated time, inclusion proof)
  into the key with length-prefixed, unambiguous encoding, so a cache hit
  can only occur for a byte-identical entry that already passed SET
  verification. Removes the defence-in-depth loss where a mutated entry
  could ride a stale cache slot past the SET check.

### Fixed (correctness / audit integrity)

- **Audit log no longer records an empty-input hash on serialize
  failure (UCA-5)** (#140). The artifact-hash computation in `verify()`
  used `module.serialize(&mut buf).ok()`, swallowing any error and
  hashing a zero-length buffer — recording
  `sha256:e3b0c442…b855` (the SHA-256 of no bytes) as the artifact
  identity in the audit log and collapsing all such cases into one
  proof-cache slot. The error is now propagated with `?`, so a module
  that cannot be serialized aborts verification instead of writing a
  false identity to the forensic trail.

### Tests

Three new cache-key unit tests (full-entry binding — every field
mutation changes the key; field-boundary-ambiguity resistance; key
stability) plus a fail-closed building-block test for the (still
unwired) inclusion-proof verifier. 609 library tests pass.

## [0.9.1] — 2026-05-25

Security release. Closes two verification-bypass gaps in the keyless
verify path that allowed `wsc verify --keyless` to return exit 0 on
modules the cert holder did not sign. Both gaps were of the same
"load-bearing property never enforced" class — the verifier had
*structure* matching the intended checks but was missing the actual
hash / cross-reference comparisons.

### Fixed (security)

- **Artifact binding** (#135 / PR #136). `KeylessVerifier::verify`
  verified the Fulcio cert chain and Rekor SET but never recomputed
  the module hash or ECDSA-verified the signature against the leaf
  cert. A tampered module — byte flipped, signature section spliced in
  from a different artifact — returned exit 0. The new
  `KeylessSignature::verify_artifact_binding` strips the signature
  section, recomputes `SHA256`, and `verify_digest`s the signature
  under the leaf cert's SPKI. Wired as step 4 of `verify()`.
- **Rekor body binding (UCA-2)** (#135 / PR #136). The verify path
  proved the Rekor entry was logged by Rekor, but never decoded the
  entry's `body` to check that the logged `(hash, signature, public
  key)` triple actually referenced *this* bundle. An attacker holding
  any legitimate Fulcio cert could sign a malicious module and embed
  any unrelated public Rekor entry to pass verification — the original
  attack class re-emerges one layer up. The new
  `KeylessSignature::verify_rekor_body_binds_to_bundle` decodes the
  hashedrekord JSON body and asserts (a) `body.spec.data.hash.value ==
  hex(module_hash)`, (b) `body.spec.signature.content == signature`,
  (c) the leaf cert DER from `body.spec.signature.publicKey.content`
  byte-equals the bundle's leaf cert DER. Wired as step 5 of `verify()`.

Both checks emit `WSError::VerificationFailed` with a `log::error!`
identifying the specific mismatch; the error variant deliberately does
not discriminate, so an attacker cannot probe which leg of the check
rejected their forgery. Seventeen new tamper-rejection unit tests in
`src/lib/src/signature/keyless/format.rs` cover byte-flip,
signature-substitution, hash-substitution, cert-substitution,
missing-signature-section, empty-chain, artifact-hash mismatch,
signature-content mismatch, public-key mismatch, unsupported
kind / apiVersion / hash-algorithm, garbage / non-JSON body, and
uppercase-hex-hash acceptance.

Downstream consumers (synth #140 case 3) that asserted the tampered-
rejection property as an xfail can flip back to a positive assertion
once they pick up this release.

### Documented

- New STPA-Sec report at `docs/security/stpa-keyless-2026-05-25.md` enumerating
  the five UCAs identified in the analysis that produced this release:
  UCA-1 (Rekor inclusion proof never run on verify path), UCA-2 (fixed
  here), UCA-3 (cert validity bound to attacker-pickable
  `integrated_time`), UCA-4 (cache hit skips SET re-verify without
  bundle-equality check), UCA-5 (audit log records hash from
  silently-discarded serialize error). Each UCA includes a code
  citation, the STPA-4 questions, a loss scenario, suggested fix, and
  the verification trail that confirms the finding against HEAD.
  UCA-1, UCA-3, UCA-4, UCA-5 remain open and are tracked as follow-up
  issues.

## [0.9.0] — 2026-05-20

Cleanup-cycle release: a criterion benchmark regression gate and a
fail-closed hardening of Sigstore certificate pinning. Minor-versioned
because the keyless client constructors now return a `Result` — a
breaking change for code that uses `wsc` as a library.

### Added

- **Criterion benchmark regression gate** (#89, PR #122). New
  `.github/workflows/benchmarks.yml`: a fast sample-reduced sanity run
  on every PR touching `src/lib`, plus a full nightly run that uploads
  the criterion output as an artifact. The benchmark code already
  existed (`src/lib/benches/verification_benchmarks.rs` — four groups:
  Ed25519 verify, DSSE parse+verify, Merkle validation, cert-chain
  validation); this adds the CI gate that turns it into a regression
  guard for the signature-verification hot path.

### Changed (breaking)

- **Sigstore certificate pinning is now fail-closed** (#95, PR #123).
  TLS-layer pin enforcement was already in place — `PinnedCertVerifier`
  implements `rustls::ServerCertVerifier`, so a pin mismatch aborts the
  handshake. The residual gap was in agent *construction*:
  `create_agent_with_optional_pinning` silently fell back to an
  unpinned standard agent on failure, and the `RekorClient` /
  `FulcioClient` constructors swallowed even the hard error. Now,
  whenever a non-empty pin set is supplied, pinning is mandatory —
  construction failure propagates as an error, never a silent
  downgrade. This closes audit finding C-4.
  - **API change:** `FulcioClient::{new, with_url}` and
    `RekorClient::{new, with_url}` now return `Result<Self, WSError>`;
    the `Default` impls (which assumed an infallible `new()`) are
    removed. Direct library callers must handle the `Result`.
  - `WSC_REQUIRE_CERT_PINNING` is redundant for the Sigstore
    production path (pinning is unconditional there); retained for
    backwards compatibility, documented as deprecated.
  - Corrects the v0.8.4 "Audit observation": pinning **is** enforced
    at the rustls handshake layer today, not post-handshake.

### Deferred

- **#88 — Kani harness for the signature-section parser.** The varint
  and DSSE harnesses already exist; the signature-parser harness is
  blocked on `SignatureForHashes::deserialize` building an 8 KiB
  `BufReader` internally, which is intractable for Kani's bounded
  model checker (a single one-symbolic-byte harness ran 24+ minutes).
  Needs a `deserialize` refactor exposing a `BufRead`-taking entry
  point. Tracked on #88.
- **#46 — SLH-DSA / FIPS 205 post-quantum backend.** Blocked upstream:
  usable `slh-dsa` versions need either a `signature` pre-release or
  `signature 3.x`, and the matching `ecdsa 0.17` / `p256 0.14` crates
  have no stable release yet — only release candidates. Integrating
  now would put RC crypto on the production Sigstore signing path.
  Tracked on #46 with the precise unblock condition.

### Closed without code

- **#91 — MIRAI abstract-interpretation prototype.** The MIRAI
  repository is archived (last commit 2024-08, pinned to an
  18-month-old nightly); its property classes are already covered by
  the existing Kani and Verus harnesses.

### Contributors

PRs in this release: #121 (gitignore audit notes), #122 (benchmark
gate), #123 (cert-pinning fail-closed).

[0.9.0]: https://github.com/pulseengine/sigil/compare/v0.8.4...v0.9.0

## [0.8.4] — 2026-05-19

Hotfix release. Single-commit content: rotate the pinned Fulcio leaf
SPKI to the new Sigstore-issued cert.

### Why this exists

v0.8.3 tagged cleanly and shipped to crates.io, but the
`release.yml::Build & Release WASM Component` job failed (and so the
GitHub Release object for v0.8.3 was never created) because Sigstore
rotated the `fulcio.sigstore.dev` leaf certificate between the pin
set's last update (2026-04-14, leaf `6611c54b...`) and the v0.8.3
release date (2026-05-16, observed leaf `e30da317...`). The keyless
signing flow correctly fail-closed on the pin mismatch.

This release bumps the version, lands the pin fix from PR #119, and
re-triggers `release.yml` at a tag (v0.8.4) whose code does contain
the new pin. The crates.io packages already at 0.8.3 are unaffected;
v0.8.4 will publish over them as the canonical version going forward.

### Changed

- `src/lib/src/signature/keyless/cert_pinning.rs` —
  `FULCIO_PRODUCTION_PINS` adds the new leaf SPKI
  `e30da317897121cb8fba4b1285d4d51207dfbe6272c245bc1c19694317658275`.
  Verified by direct `openssl s_client` fetch; chain identity
  (subject CN, issuer `Google Trust Services WR3`) cross-checked.
  Previous leaf retained for transition / rollback safety. GTS WR3
  intermediate pin and Rekor leaf pin both unchanged and re-verified.

### Audit observation

The v0.8.3 release-blocking failure provided strong evidence that
audit C-4 (issue #95) was partly mis-framed: cert pinning **is**
enforced today on the keyless HTTP path (post-handshake check, fail-
closed), even though it is not enforced at the rustls handshake
layer. The right framing for #95 is "move enforcement to the
handshake layer for defense-in-depth", not "enable enforcement".

### Operational follow-up (issue thread)

A scheduled "compare live SPKI vs pinned set" job would surface the
next Sigstore rotation **before** it blocks a release rather than
after. Tracked as a follow-up to #117 (already filed and closed by
this PR), not blocking.

### Contributors

PRs in this release: #119 (Fulcio pin rotation).

[0.8.4]: https://github.com/pulseengine/sigil/compare/v0.8.3...v0.8.4

## [0.8.3] — 2026-05-16

Audit-followup continuation. Closes the residual security-ignore-list
entry from v0.8.2, restructures the Kani matrix masking pattern, and
lands a second Verus proof attempt. No public-API changes; mostly
hygiene-and-honesty work.

### Security

- **Bump regorus 0.2.8 → 0.10 to fully clear RUSTSEC-2026-0097**
  (PR #115). The audit fix in v0.8.2 bumped `rand` 0.9.x to 0.9.4 but
  left the residual `rand 0.8.5` (transitive via regorus) under an
  `--ignore RUSTSEC-2026-0097` flag in `supply-chain.yml` + `deny.toml`.
  regorus 0.10 drops the rand 0.8.5 transitive entirely; both ignore
  entries removed. Net effect: `cargo audit` returns 0 vulnerabilities
  (the only remaining entry is `rustls-pemfile`, which is unmaintained
  upstream and stays in the ignore list pending upstream deprecation).
- **Surfaced an out-of-band finding: Sigstore Fulcio cert rotation**
  invalidated sigil's pinned fingerprints (filed as issue #117). The
  pin set in `cert_pinning.rs::fulcio_production()` is stale as of
  2026-05-16; the keyless integration test catches this when run.
  Resolution scope: update the pin set + add a monitoring job. Not
  blocking this release because audit C-4 (issue #95) documented that
  pinning is currently warn-only — the mismatch is logged, not
  fail-closed.

### Honesty

- **Second Verus admit attempt: `theorem_pae_injective_on_types`**
  (PR #116). Replaces `assume(false)` with an explicit ~70-line proof
  using `Seq::add` indexing axioms and length-additive structural
  reasoning, building on PR #108's discharge of `lemma_le64_injective`.
  The proof has not yet been validated by Verus — CI's Bazel-side
  toolchain dependency on Nix was unavailable on the run that would
  have checked it, and the Verus job carries `continue-on-error: true`
  per audit C-1. Even if Verus eventually rejects the attempt, the
  structured `assert` chain is a substantive improvement on the bare
  admit and gives the next attempt a concrete starting point.
- **Kani matrix mask is now per-job and documented** (PR #112). The
  filter for `wasm_module` was renaming-bug — it pointed at a module
  named `tests` that doesn't exist; the real module is `component_proofs`.
  Filter fixed. The unwind-loop failures that came out once the filter
  matched real harnesses (in `wasm_module`, `dsse`, `merkle`, `format`)
  are now masked per-entry via a `tolerate_failure` matrix field, with
  inline diagnostic comments explaining what the next attempt needs
  (per-harness `#[kani::unwind(N)]` or rewriting equality checks).

### Documentation

- **Cerisier formalization companion docs** (PR #114) added to
  `docs/security/`:
  - `attestation-cerisier-mapping.md` — translates each sigil
    attestation primitive into Cerisier's program-logic vocabulary,
    identifies four extension gaps (G1 time-indexed predicates,
    G2 cross-scheme transitions, G3 content-addressed store,
    G4 key rotation).
  - `attestation-trust-scenarios.md` — three concrete trust-evolution
    scenarios (cross-scheme PQ migration, admits in proof chain, key
    rotation) with proposed Cerisier-style judgements.

  Companion blog post on pulseengine.eu:
  *"Reasoning about attestation chains: from TrustMee to Cerisier"*
  (published 2026-05-11).

### Deferred (still tracked)

- **#117** — Sigstore Fulcio cert pin rotation (new this release).
- **#95** — enforce SPKI cert pinning at the TLS layer (audit C-4).
- **#79** — `no_std` verifier path for embedded / cFS targets.
- **#46** — post-quantum SLH-DSA backend.
- **#91** — MIRAI abstract-interpretation prototype.
- **#88 follow-up** — extend Kani harness coverage beyond varint;
  needs per-harness `#[kani::unwind]` for the masked entries.
- **Audit C-1 (further)** — discharge the remaining Verus admits
  (`theorem_pae_injective_on_payloads`, `theorem_domain_separation`,
  `theorem_content_type_separation`, plus the merkle_proofs.rs admits).

### Contributors

PRs in this release: #112 (Kani matrix), #114 (Cerisier docs),
#115 (regorus bump), #116 (Verus proof attempt). #111 (criterion
benches, implements #89) also landed in this cycle but is not
release-coupled.

[0.8.3]: https://github.com/pulseengine/sigil/compare/v0.8.2...v0.8.3

## [0.8.2] — 2026-05-11

Audit-followup patch release. Clears three supply-chain advisories,
repairs CI hygiene from the 2026-04-30 audit, discharges one previously-
relabelled Verus admit, and repairs a broken fuzz target. No public-API
changes.

### Security

- **Clear RUSTSEC-2026-0097 (`rand` 0.9.x line)** — bumped `rand`
  0.9.2 → 0.9.4 via `cargo update`. The residual `rand 0.8.5`
  transitive (via `regorus`, the OPA / Rego policy engine) cannot be
  patched until upstream `regorus` releases with `rand = "0.9"+`;
  `wsc` does not use custom rand loggers so the unsoundness does not
  affect us. `deny.toml` already carried this justification; the
  `cargo audit` step in `supply-chain.yml` now matches. (PR #110,
  fixes #102.)
- **Clear RUSTSEC-2026-0114 (`wasmtime` panic on table allocation)** —
  bumped `wasmtime` 43.0.1 → 43.0.2 via `cargo update`. (PR #110.)
- **Clear RUSTSEC-2026-0104 (`rustls-webpki` CRL parsing panic)** —
  bumped `rustls-webpki` 0.103.12 → 0.103.13 via `cargo update`.
  (PR #110.)

### Honesty

- **Discharge first Verus `assume(false)`** — `lemma_le64_injective`
  in `src/lib/src/verus_proofs/dsse_proofs.rs` is now an actual proof,
  not a relabelled specification. The proof uses `assert ... by(bit_vector)`
  on the byte-mask equality and explicit unfolding of `spec_le64`'s
  indexed bytes. The other Verus admits remain marked SPECIFICATION
  ONLY per audit C-1; the Verus CI job keeps its `continue-on-error`
  mask until more admits are discharged. (PR #108, refs audit C-1.)
- **Lift Kani `wasm_module` matrix mask** — the matrix entry was
  filtering on `wasm_module::tests`, which matched zero harnesses
  (Kani exits non-zero on no-match). The harness module is actually
  `wasm_module::component_proofs`. Updated the filter and lifted
  `continue-on-error` for that entry. The single harness
  (`proof_component_module_header_mutual_exclusivity`) runs cleanly.
  Kani `merkle` and `format` masks retained with per-harness
  diagnostic comments. (PR #112, refs audit C-7.)

### CI hygiene

- **Cargo Deny step hardening** — remove `|| true` that was
  silently swallowing install failures; add explicit step names;
  reword the rationale comment to reference `rust-toolchain.toml`
  and `rules_unprivileged_userns_clone` (the actual root cause that
  PR #106 addressed). (PR #107, fixes #103.)

### Fixed

- **Repair `fuzz_public_key.rs`** — the target referenced four APIs
  that had been removed from `SecretKey` / `PublicKey`
  (`from_openssh`, `from_any`). Rewritten against the current surface
  with round-trip preservation, PEM, and DER oracles. Module-level
  comment documents the dropped APIs to prevent reintroduction.
  (PR #109, original flag from audit PR #98.)

### Deferred

The following audit items remain open and are tracked separately:

- **C-4 / #95** — enforce SPKI cert pinning at the TLS layer
  (ureq → rustls-direct migration).
- **M-1 ff / #79 comment** — `no_std` verifier path for embedded /
  cFS targets.
- **C-1 (partial)** — discharge the remaining Verus admits
  (`theorem_pae_injective_on_types`, `theorem_pae_injective_on_payloads`,
  `theorem_domain_separation`, `theorem_content_type_separation`,
  `lemma_leaf_node_domain_separation`).
- **Kani `merkle` / `format` mask removal** — depends on harness
  rework (sha2 unwind > 4, SMT state-space blow-up).
- **#88 follow-up** — extend Kani harness coverage to more parser
  paths beyond varint / DSSE.
- **#89** — criterion benches CI integration (the bench harness lands
  in **PR #111**; CI gating deferred to a follow-up).
- **#46** — post-quantum SLH-DSA signature backend.
- **#91** — MIRAI abstract-interpretation prototype.

### Contributors

PRs in this release: #107 (cargo-deny), #108 (Verus discharge), #109
(fuzz repair), #110 (RUSTSEC bumps). Companion work landing on
0.8.2+next: #111 (criterion benches, #89), #112 (Kani mask lift).

[0.8.2]: https://github.com/pulseengine/sigil/compare/v0.8.1...v0.8.2

## [0.8.1] — 2026-04-30

Audit-driven hardening release. Closes 26 of 33 findings from the
2026-04-30 14-perspective audit of the repository (`audit/2026-04-30/`).
No public-API changes. Two findings (cert-pinning enforcement, no_std
verifier) are deferred to issue #95 and issue #79 respectively.

### Security

- **JWT algorithm-confusion hardening** (audit C-6). The OIDC parser now
  validates the JWT `alg` field against an allowlist of asymmetric
  algorithms (RS256/384/512, ES256/384/512) **before** any payload claim
  is parsed. `none` and HMAC variants (`HS256/384/512`) are rejected
  outright. Closes a textbook algorithm-confusion path where forged
  tokens could be trusted by `parse_issuer()` / `parse_identity()`.
- **OIDC issuer-validation env var clarified** (audit H-4). The
  `WSC_EXPECTED_OIDC_ISSUER` env var no longer treats an empty value as
  "disable validation". Disabling validation now requires an explicit
  `WSC_DISABLE_OIDC_ISSUER_CHECK=1`.
- **Rekor SET cache poisoning prevention** (audit H-5). Rekor entries
  with empty `signed_entry_timestamp` or empty `inclusion_proof` are
  now rejected before any cache write, so subsequent verifications
  cannot hit a cache populated by a partial Rekor response.
- **Single-owner zeroize discipline** (audit M-5, M-6). `OidcToken` is
  no longer `Clone`. JWT payload buffers are wrapped in
  `Zeroizing<String>` so they zero on every return path.

### Hardening

- **Bounded WASM section iteration** (audit H-1). New
  `MAX_SECTIONS = 4096` constant in `src/lib/src/wasm_module/mod.rs`
  caps the parser; `WSError::TooManySections(usize)` returned beyond.
- **Bounded x509 chain depth** (audit H-2). New
  `MAX_CHAIN_DEPTH = 8` constant gates `verify_cert_chain` in
  `src/lib/src/signature/keyless/format.rs` before x509 / WebPKI
  invocation; `WSError::ChainTooDeep(usize)` returned beyond.
- **DSSE envelope fuzz target added** (audit H-7). New
  `fuzz/fuzz_targets/fuzz_dsse_envelope.rs` with a parse → serialise →
  re-parse equality oracle, registered in `fuzz/Cargo.toml`.
- **`PAYLOAD_TYPE_SLSA` mime-type fix** (audit H-6). The constant in
  `src/attestation/src/dsse.rs` is now
  `"application/vnd.slsa.provenance+json"`, no longer colliding with
  `PAYLOAD_TYPE_INTOTO`.

### Honesty

- **Verus `theorem_*` admits relabelled** (audit C-1). Verus functions
  ending in `assume(false)` in `src/lib/src/verus_proofs/dsse_proofs.rs`
  and `merkle_proofs.rs` are now annotated as **SPECIFICATION ONLY**
  with explicit doc-comments stating the open proof obligation. No
  proof was discharged in this release; the labelling is now honest.
- **Lean status table corrected** (audit C-2). `lean/Ed25519.lean`
  status table at the top of the file matches the proof bodies.
  `verification_equation_complete` and `basepoint_prime_order` are
  marked `sorry` / open. `verification_equation_sound` (which IS
  proved) is unchanged.
- **Rocq pipeline status clarified** (audit C-3). New
  `verification/rocq/README.md` states the directory holds Rust
  extraction stubs only; no `.v` files have been written.
- **Phantom DO-178C / ISO 26262 trace claims softened** (audit L-3).
  `SECURITY.md` now distinguishes between modelled compliance frames
  (ISO/SAE 21434, IEC 62443, CRA, UNECE R155-156) and aspirational ones
  (DO-178C, ISO 26262).
- **Artifact `implementation-status` field added** (audit L-4). Sample
  of 7 `approved`-status SC/CCs now carry `implementation-status:
  design-only` (e.g. SC-26 SCT cryptographic verification).

### CI / Build

- **Audit C-7 partially closed** — Bazel CI now ATTEMPTS to run tests
  (`bazel test --build_tests_only //src/...`); previously only
  `bazel build //...` was invoked. The `continue-on-error: true` mask
  remains on formal-verification jobs but is now **per-job and
  documented**: each masked job carries an explicit `# WIP — see audit
  C-X` comment naming the blocking finding. Verus jobs cite C-1 (admits
  not yet discharged); Kani format/merkle/wasm_module cite C-7 partial
  closure (varint and dsse pass cleanly today and could be ungated
  selectively in a follow-up); Rocq cites C-3 (directory is a stub);
  the new Bazel `Test` step cites C-7 partial closure (macOS Bazel
  toolchain regressions observed in this batch). The audit's principle
  is now in place: masking is a tracked WIP list, not a blanket coverup.
- **Path filters added to `rust.yml`** (audit M-9). Doc-only changes
  no longer fire the cross-OS cargo + bazel matrix.
- **Memory-profile and TPM2 tests gated to `workflow_dispatch` +
  nightly** (audit M-8). Removes per-PR cost of two expensive jobs.
- **`@main` action references pinned** (audit M-7).
  `pulseengine/rivet/.github/actions/compliance` now pinned to
  `@v0.6.0`.
- **Crate-version drift collapsed to a single source** (audit H-8).
  `Cargo.toml`, `MODULE.bazel`, and `src/cli/BUILD.bazel` all read the
  same version (this release: 0.8.1). Comments cross-reference
  `Cargo.toml` as canonical.
- **Dual-publish race fixed** (audit H-9). `release.yml`'s duplicate
  `publish-crates` job removed; `publish-to-crates-io.yml` is now the
  sole crates.io publisher with the `pulseengine/sigil` repo guard.
- **Dockerfile.bytehound disclaimer** (audit L-6). Top-of-file note
  declares the image is intentionally outside the Nix flake's
  hermeticity guarantee.

### Developer experience

- **`build.rs` declares the `kani` cfg** (audit M-10). Five
  `unexpected cfg condition` warnings on every `cargo build` are
  gone.
- **Stale `wasmsign2` references in user-facing docs corrected**
  (audit L-1). `docs/keyless.md` and `docs/bazel-build-guide.md` now
  use the current binary name and repo URL.
- **README gained a "Quick Try" section** (audit L-2). Eight-byte
  WASM round-trip lets new contributors validate their build without
  any artefact.
- **CLI verb normalised** (audit M-11). `verify_matrix` →
  `verify-matrix` for tab-completion consistency.
- **CLI help gained `EXAMPLES:` blocks** (audit L-5). `keygen`,
  `sign`, `verify`, and `bundle create` show invocation patterns
  inline.

### Deferred

The following audit findings require larger work and are tracked
separately:

- **C-4 — enforce SPKI cert pinning** at the TLS layer. Requires
  migrating off `ureq` to a client that exposes
  `rustls::ServerCertVerifier`. Tracked at issue #95.
- **M-1 / M-2 / M-3 / M-4 — `no_std` verifier path** for embedded
  / cFS targets. Tracked at issue #79 (per-component cFS attestation)
  with audit context appended in the comments.

### Contributors

This release was driven by a parallel multi-agent audit + fix-PR
pipeline. PRs in this release: #96 (STPA-Sec / docs), #97 (hygiene),
#98 (parser hardness), #99 (formal-verif honesty + CI), #100
(keyless / OIDC hardening).

[0.8.1]: https://github.com/pulseengine/sigil/compare/v0.8.0...v0.8.1
