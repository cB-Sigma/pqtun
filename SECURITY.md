# Security

## Reporting a vulnerability

Please report it privately through GitHub's
[security advisories](https://github.com/cB-Sigma/pqtun/security/advisories/new),
not in a public issue. We aim to answer within three working days.

## What pqtun promises

- Traffic between two pqtun ends is encrypted with TLS 1.3 using a hybrid
  ML-KEM key exchange (X25519MLKEM768, SecP256r1MLKEM768 or
  SecP384r1MLKEM1024), or not at all.
- A connection is forwarded only after the peer has proven, by signing the
  handshake, that it holds the ML-DSA-65 key whose fingerprint is allowed.
- A tunnel that ends without a TLS close_notify reaches the application as a
  reset, never as a clean end of stream.

Everything cryptographic is Go's standard library (`crypto/tls`,
`crypto/mldsa`). pqtun's own code chooses settings, checks fingerprints and
copies bytes.

## Review log

pqtun has had no outside audit. These are our own passes.

### December 2026: two independent internal reviews before v0.1.0

One review covered the TLS and tunnel code, reading Go 1.27's `crypto/tls`
source to confirm its behaviour. The other covered the installer, release
workflow and packaging, including a GoReleaser snapshot build. Findings and
what was done:

| Finding | Severity | Fix |
|---|---|---|
| Accept errors other than timeouts (EMFILE from a connection flood) stopped the server | medium-high | All accept errors except a closed listener are retried with back-off; at most 256 handshakes run at once (`MaxHandshakes`) |
| Peers file reload compared mtime and size, so a same-size edit keeping the mtime (`cp -p`, `rsync -a`) kept a removed peer allowed; a deleted file kept the last set | medium | The file is read for every connection and fails closed |
| A tunnel cut without close_notify (a forged FIN) reached the application as a clean EOF, because `crypto/tls` reports that as `io.EOF` at a record boundary | low-medium | The TCP end under TLS is watched; a truncation ends the tunnel with a reset on both sides |
| The allowlist was checked in `VerifyConnection`, which runs before the peer's signature is checked: different alerts revealed whether a public key was allowed, and logs showed unproven fingerprints | low | The allowlist is checked after the handshake; logs only show proven fingerprints |
| Base32 accepted 15 other spellings of the last character of a fingerprint (never matching, but confusing) | low | Only the canonical spelling is accepted |
| With `$CREDENTIALS_DIRECTORY` set but no key in it, a `./pqtun.key` in the working directory was used | low | Under systemd only the credential is used; a key readable by other users is warned about |
| The installer's cosign identity accepted any workflow of the repository, on any ref or event | medium | Only `release.yml` run by a pushed `v*` tag is accepted; `PQTUN_REQUIRE_SIGNATURE=1` and a `gh attestation` fallback added |
| Release workflow actions pinned by tag | medium | Pinned by commit SHA; GoReleaser pinned; the release job runs in a `release` environment, to be protected with required reviewers |
| Installer ran partly if the download was cut; no FreeBSD hash tool; MIPS byte order guessed without `od` | low | Wrapped in `main`; FreeBSD `sha256`; refuses without `od` |
| Packages did not reload systemd; the `.apk` was described as having a service | low | Postinstall runs `systemctl daemon-reload`; README corrected |

Checked and found sound: no session resumption or 0-RTT path skips the
checks; a HelloRetryRequest can't bring in a classical group; the handshake
signature is always checked against the pinned leaf key; key files are
created with `O_EXCL` and mode 0600; no secrets are logged.

Open: `dockers`/`docker_manifests` are deprecated in GoReleaser in favour of
`dockers_v2`; the Debian architecture labels of armv6 and mips64 packages
need checking; the signing flow is untested until the first release.
