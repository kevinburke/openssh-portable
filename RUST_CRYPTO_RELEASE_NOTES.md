# rust-crypto-v0.2.1

This release includes [OpenSSH 10.7](https://www.openssh.org/txt/release-10.7)
and the upstream fixes through `fe2fff06a`. Both portable release tags point
to the same source and the binaries report `OpenSSH_10.7p2`. The fork retains
the v0.2.0 key exchange and authentication defaults.

- Rust DH group exchange now sends the exchange hash input to the monitor
  for verification before signing. All builds validate the full text of
  each command-line ProxyJump hop, including URI parameters.
- Rust matches hashed hostnames case-insensitively and enforces the
  65,536-byte limit on individual certificate principals during parsing.
  Both Ed25519 parsers now free the previous key when replacing it.
- `ssh-keygen -r` can now generate SSHFP records for supported ML-DSA
  composite keys. See [README.dns](README.dns) for older clients.

## Validation

All 216 Rust tests passed. Linux unit tests passed with Rust, OpenSSL
and bundled C. Isolated Linux containers exercised password and
keyboard-interactive authentication, host-based authentication,
authorized key and principal commands, agent access controls, SFTP
chroot and DNSSEC-validated SSHFP records on all three builds.
The OpenSSL build also passed four PKCS#11 tests using SoftHSM.

This is a source release. Run `autoreconf` before `./configure`.
See the [build guide](RUST_CRYPTO_BUILD.md#configure-and-build) for
the Rust backend options.

# rust-crypto-v0.2.0

The fork now tracks upstream OpenSSH 10.6p2. These changes apply to both
`ssh` and `sshd` across the OpenSSL, Rust and bundled C builds.

- Key exchange requires an ML-KEM-768 hybrid by default. Peers with no
  shared hybrid disconnect before authentication.
- Host, user and host-based authentication prefer ML-DSA composite keys.
  The same policy applies to certificate signers. P-384 and RSA with SHA-2
  are transitional options on builds that support them. The default RSA
  minimum is 3072 bits for both the certified key and its CA.
- `ssh-keygen` defaults to ML-DSA-44/Ed25519 when available. `ssh-keygen -A`
  generates missing default host keys and exits with an error if generation
  fails. Clients look for composite identities first among default key files.
- `ssh-keygen -r` now exits unsuccessfully when it cannot generate an SSHFP
  record, including when given a composite key.

An upgrade can interrupt access if either endpoint relies on standalone
Ed25519, ECDSA P-256, or an undersized RSA key. This includes deployments
where only the CA uses a retired key type. Stage replacement credentials
and verify a fresh login before removing the old trust anchors.
When upgrading from v0.1.9, enable `CASignatureAlgorithms +ssh-mldsa44-ed25519`
on old endpoints before they need to verify certificates signed by the new CA.
[Deployment guide](RUST_CRYPTO_BUILD.md#deploying-the-new-ssh-defaults).

# rust-crypto-v0.1.9

Rust crypto backend fork based on OpenSSH 10.5p1.

## Changes

- Rebase the Rust backend integration onto upstream OpenSSH 10.5, including
  adaptations for the detached Ed25519 API, fractional timeouts, algorithm
  restrictions, and configuration parsing and output.
- Add `mlkem768nistp256-sha256` using ML-KEM-768 and NIST P-256, including
  client and server support, session-state restoration, and rekeying.
  The default key-exchange preference order is unchanged.
- Audit 914 Ed25519 edge-case vectors against Rust, OpenSSL, and bundled C.
  Preserve Rust's strict verification policy and retain 69 representative
  vectors as shared regression tests. The implementations intentionally
  differ on some edge cases; ordinary known-answer signatures pass on all.
- Update release checks for upstream's required OpenSSL elliptic-curve
  support, linked worktrees, formatting, and panic boundaries. Add hybrid
  key-exchange fuzz smoke coverage and forced-algorithm integration tests.

## Validation

- 214 Rust tests pass on macOS and Linux.
- The full Docker release gate passes for Rust, OpenSSL, bundled C, and
  GCC 12 with warnings treated as errors, plus 12 SSH integration tests.
- ML-KEM/P-256 login and rekeying pass with Rust at both ends and in both
  Rust/OpenSSL client/server combinations.
- Independent hybrid known-answer tests cover a leading-zero ECDH secret.
  Negative tests cover malformed points and lengths, noncanonical KEM keys,
  implicit ciphertext rejection, and ephemeral-key cleanup.

## Building

This is a source release. See [the build guide](RUST_CRYPTO_BUILD.md) for
platform dependencies, build instructions, and supported functionality.
The source checkout needs `autoreconf` before `./configure`.

The Rust build reports:

```
OpenSSH_10.5p1 rust-crypto-v0.1.9, Rust crypto backend
```
