# pqtun

Post-quantum encryption for any TCP connection. One binary on each end, no certificate authority, no silent fallback.

[![Go Reference](https://pkg.go.dev/badge/github.com/cB-Sigma/pqtun.svg)](https://pkg.go.dev/github.com/cB-Sigma/pqtun) [![test](https://github.com/cB-Sigma/pqtun/actions/workflows/test.yml/badge.svg)](https://github.com/cB-Sigma/pqtun/actions/workflows/test.yml) [![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE) [![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)

> **Experimental, not audited.** The cryptography is Go's standard library, but
> this program has had no outside review. Read [Limits](#limits) before you rely on it.

Put pqtun on both ends of a connection you can't change, such as a legacy
application, a device sending MQTT or Modbus, or a database link between two
sites. The traffic between them is then protected against "harvest now,
decrypt later": traffic recorded today can't be decrypted once quantum
computers can break today's key exchange. The application on each end keeps
talking plain TCP to `localhost`, and neither end needs code changes.

```
  device                                            server
┌───────────────────────────┐               ┌─────────────────────────────┐
│ app ──TCP──▶ pqtun client │══ TLS 1.3 ═══▶│ pqtun server ──TCP──▶ app   │
│      localhost:1883       │  X25519MLKEM768│              127.0.0.1:1883 │
└───────────────────────────┘  ML-DSA-65 keys└─────────────────────────────┘
```

It is plain TLS 1.3 with settings that can't be weakened:

- **Key exchange:** hybrid X25519 + ML-KEM-768 (FIPS 203) only. A peer that
  offers anything else is refused; there is no classical fallback to
  negotiate down to. P-256 + ML-KEM-768 and P-384 + ML-KEM-1024 are accepted
  too.
- **Identities:** each end has an ML-DSA-65 key (FIPS 204), which signs the
  handshake. Peers are pinned by key fingerprint, as in SSH: the server keeps
  a file of allowed client fingerprints, and the client is given the server's.
  No certificate authority, no expiry dates to renew.
- **No custom cryptography:** `crypto/tls` runs the handshake and
  `crypto/mldsa` makes the keys. pqtun only chooses the settings, checks the
  fingerprints and copies bytes. The whole program is about 800 lines, comments included.

## Quick start

Install on both machines (other ways [below](#install)):

```sh
curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqtun/main/install.sh | sh
```

Make a key on each end. `keygen` prints the fingerprint to give to the other side:

```sh
server$ pqtun keygen
wrote pqtun.key (ML-DSA-65, keep it private)
pq1uqhna675eplgbhqveliymwfjarrwieekms3rh4ctiekmjcxgax3q

device$ pqtun keygen
wrote pqtun.key (ML-DSA-65, keep it private)
pq1rul7luv5kwgni2tgtnfufwmkxel4pc5sxfqoair4iuirscc4w62q
```

On the server, allow the device and put pqtun in front of the application:

```sh
server$ echo "pq1rul7luv5kwgni2tgtnfufwmkxel4pc5sxfqoair4iuirscc4w62q  device-17" >> peers.txt
server$ pqtun server -listen :9443 -to 127.0.0.1:1883 -peers peers.txt
```

On the device, pin the server and point the application at `localhost:1883`:

```sh
device$ pqtun client -listen 127.0.0.1:1883 -to server.example:9443 \
          -pin pq1uqhna675eplgbhqveliymwfjarrwieekms3rh4ctiekmjcxgax3q
```

Every connection is logged with how it was protected:

```
level=INFO msg="tunnel open" from=127.0.0.1:40678 to=server.example:9443 peer=pq1uqhna… kex=X25519MLKEM768 key=ML-DSA-65
level=INFO msg="tunnel closed" … sent=6 received=22 duration=101ms
```

## Install

| How | Command | For |
|---|---|---|
| Script | `curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqtun/main/install.sh \| sh` | Linux, macOS, FreeBSD. Checks the checksum, and the signature too if `cosign` is installed. `PQTUN_VERSION` and `PQTUN_INSTALL_DIR` change what and where |
| Download | [Releases](https://github.com/cB-Sigma/pqtun/releases): one static binary per platform | Devices and machines without internet access: copy one file |
| Debian, Ubuntu | `sudo apt install ./pqtun_*.deb` | Servers, with a systemd unit ([below](#systemd)) |
| RHEL, Fedora, Alpine | `.rpm` and `.apk` on the release page | The same |
| Docker | `ghcr.io/cb-sigma/pqtun` (amd64, arm64, armv7) | A sidecar next to a container ([below](#docker)) |
| Go | `go install github.com/cB-Sigma/pqtun/cmd/pqtun@latest` | Go 1.27 or later |

Builds: Linux on amd64, arm64, armv6, armv7, 386, mips, mipsle, mips64,
mips64le (soft float, for routers without an FPU) and riscv64; macOS on
amd64 and arm64; Windows on amd64 and arm64; FreeBSD on amd64 and arm64.
Nothing needs OpenSSL or any other library.

### Verify a release

The release workflow signs `checksums.txt` keylessly with cosign and
records build provenance on GitHub:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/cB-Sigma/pqtun/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
gh attestation verify pqtun_linux_amd64.tar.gz --repo cB-Sigma/pqtun
```

## Running it

### Commands

```
pqtun keygen      [-o FILE]                  make this end's key, print its fingerprint
pqtun fingerprint [-key FILE]                print the fingerprint of a key
pqtun server -listen ADDR -to ADDR -peers FILE [-key FILE]
pqtun client -listen ADDR -to ADDR -pin FP [-pin FP...] [-key FILE]
pqtun version
```

The key is read from `-key`, else `$PQTUN_KEY`, else
`$CREDENTIALS_DIRECTORY/pqtun.key` (systemd's `LoadCredential`), else
`./pqtun.key`. `keygen` never overwrites a key and writes it readable by
its owner only. `-log json` switches the logs to JSON.

### The peers file

One fingerprint per line, optionally followed by a name for the logs; `#`
starts a comment:

```
# who may connect to this server
pq1rul7luv5kwgni2tgtnfufwmkxel4pc5sxfqoair4iuirscc4w62q  device-17     # pump house
pq1i4qlskpprvqncsvyjotwijkl6d7vfptw7nulbfppvfawi3icddfq  device-18
```

The server reads it again when it changes, so peers are added and removed
without a restart. Removing a peer stops its new connections; open ones
carry on. If the file is changed into something that doesn't parse, the
last good copy stays in use and the error is logged.

A client can be given several `-pin`s, for example while a server's key is
being replaced.

### systemd

The `.deb`, `.rpm` and `.apk` packages install `pqtun@.service`. Each
instance `pqtun@NAME` reads `/etc/pqtun/NAME.env` and the key
`/etc/pqtun/NAME.key`, and runs as an unprivileged dynamic user with the
key passed in by systemd:

```sh
sudo pqtun keygen -o /etc/pqtun/mqtt.key
sudo cp /etc/pqtun/example.env /etc/pqtun/mqtt.env     # set PQTUN_ARGS
sudo systemctl enable --now pqtun@mqtt
journalctl -u pqtun@mqtt -f
```

### Docker

```yaml
services:
  legacy-app:
    image: vendor/old-app            # listens on :8080, untouched
  pqtun:
    image: ghcr.io/cb-sigma/pqtun
    command: server -listen :9443 -to legacy-app:8080 -peers /etc/pqtun/peers.txt
    environment:
      PQTUN_KEY: /etc/pqtun/pqtun.key
    volumes:
      - ./pqtun:/etc/pqtun:ro        # pqtun.key (readable by uid 65532) and peers.txt
    ports: ["9443:9443"]
```

### As a Go library

`pqtun.Server` and `pqtun.Client` take a `net.Listener` and a function
that decides which fingerprints are allowed, so the tunnel can be built
into a Go program. See the [reference](https://pkg.go.dev/github.com/cB-Sigma/pqtun).

## Features

| Area | Implemented | Not implemented |
|---|---|---|
| Transport | TCP in and out, both directions, half-close passed on, many connections at once | UDP (see the table below), Unix sockets, SOCKS or HTTP CONNECT |
| Key exchange | TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024; everything else refused, and checked again before any byte is forwarded | Pure ML-KEM without a classical half (Go supports MLKEM1024; pqtun keeps hybrids only) |
| Authentication | ML-DSA-65 keys on both ends, signing the TLS 1.3 handshake; peers pinned by SHA-256 of the public key; peers file reloaded on change | Hybrid (composite) ML-DSA + Ed25519 signatures, as Go has no composite certificates; revocation lists (remove the line instead) |
| Operation | Logs per connection with key exchange, key type and peer; text or JSON; systemd unit with hardening; Docker image; shutdown on SIGTERM | Metrics endpoint; limits on connections per peer or in total; config file (flags and env files only); Windows service wrapper |
| Releases | Static builds without cgo for 16 platforms; `.deb`, `.rpm`, `.apk`; multi-arch image; cosign signatures, SBOMs, build provenance | Homebrew tap |

## Choosing a tunnel

Compared from each project's documentation in December 2026. Cells marked
"not checked" were not verified. Check the projects themselves before
relying on a row.

| | pqtun | stunnel 5.76+ | ghostunnel | WireGuard with ML-KEM (Tailscale, NetBird, Rosenpass) |
|---|---|---|---|---|
| Carries | TCP | TCP | TCP, Unix sockets | IP: TCP, UDP, everything |
| Post-quantum key exchange | always; refuses anything else | by default with OpenSSL 3.5 or later; falls back to classical with older OpenSSL or when the peer lacks it | not checked | yes, ML-KEM added to the WireGuard handshake or its pre-shared key |
| Post-quantum authentication | ML-DSA-65 | not checked | not checked | no: Curve25519 keys |
| Trust | pinned keys | certificates and CAs, or pinned certificates | certificates and CAs, SPIFFE | keys, managed by the product's control plane |
| Needs | one static binary | OpenSSL 3.5+ on both ends for post-quantum | one static binary | a VPN on each machine, usually a coordination service |
| Maturity | new, not audited | 20+ years, very widely deployed | years in production | widely deployed |

**Use something else when:**

- **You serve HTTPS to browsers.** nginx (with OpenSSL 3.5), HAProxy 3.3,
  Caddy, Traefik and Cloudflare already offer hybrid ML-KEM to browsers.
  pqtun needs pqtun on both ends.
- **You need UDP, or whole machines on one network.** Use WireGuard with
  ML-KEM: Tailscale, NetBird or Rosenpass.
- **You have many services in Kubernetes.** A service mesh is the better tool.
- **You want the most proven tool and can install OpenSSL 3.5 on both ends.**
  stunnel has decades of deployment behind it.

pqtun is for a few TCP connections between machines you can't change,
where an old OpenSSL or a missing VPN rules the others out, and where you
want the tunnel to refuse rather than quietly drop to classical cryptography.

## Limits

- **Not audited.** The cryptography is the Go standard library's, but how
  pqtun uses it has had no outside review.
- **Authentication is ML-DSA only.** The key exchange is hybrid, so a flaw in
  ML-KEM alone doesn't expose traffic. Authentication rests on ML-DSA-65 alone,
  so a break of ML-DSA would let an attacker impersonate a peer in a live
  connection (past traffic stays protected). Composite ML-DSA + Ed25519 is
  planned once Go supports it.
- **Interoperability with other TLS stacks is untested.** pqtun is standard
  TLS 1.3, so a stack with X25519MLKEM768 and ML-DSA certificates (OpenSSL 3.5,
  for example) should be able to act as either end with a self-signed ML-DSA-65
  certificate. That hasn't been tried yet. The tests cover pqtun against pqtun,
  and against Go's own TLS client set up classically, which is refused.
- **Bigger handshakes.** ML-DSA-65 keys are 1,952 bytes and its signatures
  3,309, so each handshake carries several kilobytes more than a classical one.
  That is negligible on most links, but it counts on very slow radio links.
- **About 6 MB per binary.** That fits servers, gateways and Raspberry Pis,
  but not routers with 8 to 16 MB of flash or microcontrollers. A smaller
  client in Rust or C may follow if there is demand.
- **FIPS 140-3 mode is not tested.** `crypto/mldsa` is not available in Go's
  v1.0.0 FIPS module.
- **Needs Go 1.27** to build, for `crypto/mldsa` and ML-DSA in `crypto/tls`.
  The release binaries need nothing.

## Fingerprints

A fingerprint is `pq1` followed by the SHA-256 of the key's
SubjectPublicKeyInfo (DER), in lower-case base32 without padding. The
self-signed certificate around the key is made afresh at each start; only
the key is pinned.

## Licence

Apache-2.0. A [cB]-Sigma project by [Codebucket Solutions](https://codebuckets.in).
