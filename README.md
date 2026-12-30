# Portable OpenSSH

[![C/C++ CI](../../actions/workflows/c-cpp.yml/badge.svg)](../../actions/workflows/c-cpp.yml)
[![VM CI](../../actions/workflows/vm.yml/badge.svg)](../../actions/workflows/vm.yml)
[![C/C++ CI self-hosted](https://github.com/openssh/openssh-portable-selfhosted/actions/workflows/selfhosted.yml/badge.svg)](https://github.com/openssh/openssh-portable-selfhosted/actions/workflows/selfhosted.yml)
[![CIFuzz](../../actions/workflows/cifuzz.yml/badge.svg)](../../actions/workflows/cifuzz.yml)
[![Fuzzing Status](https://oss-fuzz-build-logs.storage.googleapis.com/badges/openssh.svg)](https://issues.oss-fuzz.com/issues?q="Project:+openssh"+is:open)
[![Coverity Status](https://scan.coverity.com/projects/21341/badge.svg)](https://scan.coverity.com/projects/openssh-portable)

OpenSSH is a complete implementation of the SSH protocol (version 2) for secure remote login, command execution and file transfer. It includes a client ``ssh`` and server ``sshd``, file transfer utilities ``scp`` and ``sftp`` as well as tools for key generation (``ssh-keygen``), run-time key storage (``ssh-agent``) and a number of supporting programs.

This is a port of OpenBSD's [OpenSSH](https://openssh.com) to most Unix-like operating systems, including Linux, OS X and Cygwin. Portable OpenSSH polyfills OpenBSD APIs that are not available elsewhere, adds sshd sandboxing for more operating systems and includes support for OS-native authentication and auditing (e.g. using PAM).

## Cryptographic defaults in this fork

This branch is based on OpenSSH 10.7p2. Its client and server require an
ML-KEM-768 hybrid for key exchange by default. The OpenSSL, Rust and
bundled C builds all prefer
`mlkem768x25519-sha256`. The OpenSSL and Rust builds also offer
`mlkem768nistp256-sha256`, which combines ML-KEM with P-256. A peer that
offers only standalone ECDH or finite-field Diffie–Hellman cannot connect.

For host keys, user keys, host-based authentication and certificate authorities
(CAs), the defaults prefer ML-DSA composite signatures. OpenSSL, Rust and
bundled C all support `ssh-mldsa44-ed25519`. OpenSSL also supports
`ssh-mldsa87-p384`. The OpenSSL and Rust builds accept ECDSA P-384 and RSA
with SHA-2 during migration. RSA keys must be at least 3072 bits, including
RSA CAs that sign otherwise acceptable keys.

**Before upgrading**, provision a host key clients can verify and a user
credential the server will accept. Standalone Ed25519 and ECDSA P-256 keys,
including trusted CAs of those types, are disabled by default. The new
`ssh-keygen` generates ML-DSA-44/Ed25519 keys by default in all three builds.
Keep an administrative session open until a fresh login succeeds.
[Host key and CA migration guide](RUST_CRYPTO_BUILD.md#deploying-the-new-ssh-defaults).

## Documentation

The configuration manuals in this tree list the fork's algorithm defaults.
[ssh_config(5)](ssh_config.5) and [sshd_config(5)](sshd_config.5).

Upstream also publishes manuals for the individual tools.

* [ssh(1)](https://man.openbsd.org/ssh.1)
* [sshd(8)](https://man.openbsd.org/sshd.8)
* [ssh-keygen(1)](https://man.openbsd.org/ssh-keygen.1)
* [ssh-agent(1)](https://man.openbsd.org/ssh-agent.1)
* [scp(1)](https://man.openbsd.org/scp.1)
* [sftp(1)](https://man.openbsd.org/sftp.1)
* [ssh-keyscan(8)](https://man.openbsd.org/ssh-keyscan.8)
* [sftp-server(8)](https://man.openbsd.org/sftp-server.8)

## Stable Releases

[`rust-crypto-v0.2.1`](https://github.com/kevinburke/openssh-portable/tree/rust-crypto-v0.2.1)
includes the OpenSSH 10.7 fixes and keeps the defaults introduced in v0.2.0.
See the [fork release notes](RUST_CRYPTO_RELEASE_NOTES.md) and
[build guide](RUST_CRYPTO_BUILD.md#recommended-clean-build).

Upstream publishes its stable Portable OpenSSH tarballs and release notes.
[Upstream downloads](https://www.openssh.com/portable.html#downloads) ·
[Upstream release notes](https://www.openssh.com/releasenotes.html).

## Building Portable OpenSSH

### Dependencies

Portable OpenSSH is built using autoconf and make. It requires a working C compiler, standard library and headers.

``libcrypto`` from one of [LibreSSL](https://www.libressl.org/), [OpenSSL](https://www.openssl.org), [AWS-LC](https://github.com/aws/aws-lc) or [BoringSSL](https://github.com/google/boringssl) may also be used.  OpenSSH may be built without any of these, but the resulting binaries will have only a subset of the cryptographic algorithms normally available.

[zlib](https://www.zlib.net/) is optional; without it transport compression is not supported.

FIDO security token support needs [libfido2](https://github.com/Yubico/libfido2) and its dependencies and will be enabled automatically if they are found.

In addition, certain platforms and build-time options may require additional dependencies; see README.platform for details about your platform.

### Building a release

For this fork's source tags and GitHub archives, follow the
[Git build instructions](#building-from-git) to generate `configure`.
Upstream release tarballs include a pre-built `configure` script.

```
tar zxvf openssh-X.YpZ.tar.gz
cd openssh
./configure # [options]
make && make tests
```

See the [Build-time Customisation](#build-time-customisation) section below for configure options. If you plan on installing OpenSSH to your system, then you will usually want to specify destination paths.

### Building from git

From a checkout of this fork, use Autoconf to generate `configure`, then
build and test the OpenSSL variant.

```sh
autoreconf
./configure
make && make tests
```

For the experimental Rust-backed build mode, see [RUST_CRYPTO_BUILD.md](RUST_CRYPTO_BUILD.md).

### Build-time Customisation

There are many build-time customisation options available. All Autoconf destination path flags (e.g. ``--prefix``) are supported (and are usually required if you want to install OpenSSH).

For a full list of available flags, run ``./configure --help`` but a few of the more frequently-used ones are described below. Some of these flags will require additional libraries and/or headers be installed.

Flag | Meaning
--- | ---
``--with-pam`` | Enable [PAM](https://en.wikipedia.org/wiki/Pluggable_authentication_module) support. [OpenPAM](https://www.openpam.org/), [Linux PAM](http://www.linux-pam.org/) and Solaris PAM are supported.
``--with-libedit`` | Enable [libedit](https://www.thrysoee.dk/editline/) support for sftp.
``--with-kerberos5`` | Enable Kerberos/GSSAPI support. Both [Heimdal](https://www.h5l.org/) and [MIT](https://web.mit.edu/kerberos/) Kerberos implementations are supported.
``--with-selinux`` | Enable [SELinux](https://en.wikipedia.org/wiki/Security-Enhanced_Linux) support.

## Development

Portable OpenSSH development is discussed on the [openssh-unix-dev mailing list](https://lists.mindrot.org/mailman/listinfo/openssh-unix-dev) ([archive mirror](https://marc.info/?l=openssh-unix-dev)). Bugs and feature requests are tracked on our [Bugzilla](https://bugzilla.mindrot.org/).

## Reporting bugs

_Non-security_ bugs may be reported to the developers via [Bugzilla](https://bugzilla.mindrot.org/) or via the mailing list above. Security bugs should be reported to [openssh@openssh.com](mailto:openssh.openssh.com).
