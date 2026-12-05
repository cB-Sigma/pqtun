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
| Script | `curl -fsSL https://raw.githubusercontent.com/cB-Sigma/pqtun/main/install.sh \| sh` | Linux, macOS, FreeBSD. Checks the checksum, and who built the release with `cosign` or `gh` if either is installed (`PQTUN_REQUIRE_SIGNATURE=1` makes that compulsory). `PQTUN_VERSION` and `PQTUN_INSTALL_DIR` change what and where |
| Download | [Releases](https://github.com/cB-Sigma/pqtun/releases): one static binary per platform | Devices and machines without internet access: copy one file |
| Debian, Ubuntu | `sudo apt install ./pqtun_*.deb` | Servers, with a systemd unit ([below](#systemd)) |
| RHEL, Fedora | `.rpm` on the release page | The same |
| Alpine | `.apk` on the release page | The binary; the service file is for systemd, not OpenRC |
| Docker | `ghcr.io/cb-sigma/pqtun` (amd64, arm64, armv7) | A sidecar in Docker Compose or Kubernetes ([below](#docker-compose)) |
| Go | `go install github.com/cB-Sigma/pqtun/cmd/pqtun@latest` | Go 1.27 or later |

Builds: Linux on amd64, arm64, armv6, armv7, 386, mips, mipsle, mips64,
mips64le (soft float, for routers without an FPU) and riscv64; macOS on
amd64 and arm64; Windows on amd64 and arm64; FreeBSD on amd64 and arm64.
Nothing needs OpenSSL or any other library.

### Verify a release

The release workflow signs `checksums.txt` keylessly with cosign and
records build provenance on GitHub. Check that a release was built by that
workflow, run by a pushed `v*` tag in this repository, and by nothing else:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/cB-Sigma/pqtun/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository cB-Sigma/pqtun --certificate-github-workflow-trigger push
sha256sum --ignore-missing -c checksums.txt
gh attestation verify pqtun_linux_amd64.tar.gz --repo cB-Sigma/pqtun \
  --signer-workflow cB-Sigma/pqtun/.github/workflows/release.yml
```

Images are signed the same way:

```sh
cosign verify ghcr.io/cb-sigma/pqtun:0.1.0 \
  --certificate-identity-regexp '^https://github\.com/cB-Sigma/pqtun/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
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

The server reads it for every new connection, so peers are added and
removed without a restart. Removing a peer stops its new connections; open
ones carry on (restart pqtun to cut them). The file fails closed: while it
is missing, unreadable or malformed, every peer is refused and the error is
logged.

A client can be given several `-pin`s, for example while a server's key is
being replaced.

### systemd

The `.deb`, `.rpm` and `.apk` packages install `pqtun@.service`. Each
instance `pqtun@NAME` reads `/etc/pqtun/NAME.env` and the key
`/etc/pqtun/NAME.key`, and runs as an unprivileged dynamic user with the
key passed in by systemd. The key stays readable by root only; the peers
file must be readable by everyone (mode 0644), since the service runs as a
user that exists only while it runs.

```sh
sudo pqtun keygen -o /etc/pqtun/mqtt.key
sudo cp /etc/pqtun/example.env /etc/pqtun/mqtt.env     # set PQTUN_ARGS
sudo install -m 0644 /dev/null /etc/pqtun/mqtt.peers   # a server's peers, one per line
sudo systemctl enable --now pqtun@mqtt
journalctl -u pqtun@mqtt -f
```

### Docker Compose

The image is `ghcr.io/cb-sigma/pqtun`: the static binary in an empty
(`scratch`) image, running as uid 65532. Full files, with a test client:
[`examples/compose`](examples/compose).

**Server end:** pqtun in front of an application that publishes no port of
its own.

```yaml
services:
  app:
    image: eclipse-mosquitto:2            # stands in for the legacy application
    command: mosquitto -c /mosquitto-no-auth.conf
    # No published ports: only pqtun can reach it.

  pqtun:
    image: ghcr.io/cb-sigma/pqtun:0.1.0
    command: server -listen :9443 -to app:1883 -peers /etc/pqtun/peers.txt
    environment:
      PQTUN_KEY: /etc/pqtun/server.key
    volumes:
      - ./pqtun:/etc/pqtun:ro             # server.key and peers.txt; edits to peers.txt apply without a restart
    ports:
      - "9443:9443"                       # the only port open to the network
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped
```

Make the key with the image itself, then hand it to uid 65532:

```sh
mkdir -p pqtun
docker run --rm -v "$PWD/pqtun:/k" -w /k --user "$(id -u)" ghcr.io/cb-sigma/pqtun:0.1.0 keygen -o server.key
sudo chown 65532 pqtun/server.key
echo "pq1...  device-17" > pqtun/peers.txt
```

**Client end:** other services connect to `pqtun:1883` in plain TCP. That
port is on the Compose network only and is not published.

```yaml
services:
  pqtun:
    image: ghcr.io/cb-sigma/pqtun:0.1.0
    command: client -listen :1883 -to server.example:9443 -pin ${SERVER_PIN:?set SERVER_PIN}
    environment:
      PQTUN_KEY: /etc/pqtun/client.key
    volumes:
      - ./pqtun:/etc/pqtun:ro
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: unless-stopped

  app:
    image: your/app                       # configured to connect to pqtun:1883
    depends_on: [pqtun]
```

### Kubernetes

pqtun runs as a sidecar in the application's pod. The two containers share
the pod's network, so the plain side stays on `127.0.0.1` and never leaves
the pod. Full manifests: [`examples/kubernetes`](examples/kubernetes).

**Server end:** the key comes from a Secret, the peers from a ConfigMap, and
a Service exposes only pqtun's port.

```sh
pqtun keygen -o server.key
kubectl create secret generic pqtun-key --from-file=pqtun.key=server.key
kubectl apply -f examples/kubernetes/server.yaml
```

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: pqtun-peers
data:
  peers.txt: |
    pq1rul7luv5kwgni2tgtnfufwmkxel4pc5sxfqoair4iuirscc4w62q  device-17
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: legacy-app
spec:
  selector:
    matchLabels: { app: legacy-app }
  template:
    metadata:
      labels: { app: legacy-app }
    spec:
      securityContext:
        runAsNonRoot: true
        fsGroup: 65532                    # lets uid 65532 read the key (mode 0440 below)
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: app
          image: your/legacy-app          # listening on 127.0.0.1:1883
        - name: pqtun
          image: ghcr.io/cb-sigma/pqtun:0.1.0
          args: [server, -listen, ":9443", -to, "127.0.0.1:1883", -peers, /etc/pqtun/peers/peers.txt]
          env:
            - { name: PQTUN_KEY, value: /etc/pqtun/key/pqtun.key }
          ports:
            - { name: pqtun, containerPort: 9443 }
          volumeMounts:
            - { name: key, mountPath: /etc/pqtun/key, readOnly: true }
            # Mount the directory, not a subPath: subPath mounts never see ConfigMap updates.
            - { name: peers, mountPath: /etc/pqtun/peers, readOnly: true }
          securityContext:
            runAsUser: 65532
            runAsGroup: 65532
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: [ALL] }
          resources:
            requests: { cpu: 10m, memory: 16Mi }
            limits: { memory: 64Mi }
      volumes:
        - name: key
          secret: { secretName: pqtun-key, defaultMode: 0440 }
        - name: peers
          configMap: { name: pqtun-peers }
---
apiVersion: v1
kind: Service
metadata:
  name: legacy-app-pqtun
spec:
  type: LoadBalancer                      # or NodePort, or a TCP (not HTTP) ingress
  selector: { app: legacy-app }
  ports:
    - { name: pqtun, port: 9443, targetPort: pqtun }
```

To add a client, edit the `pqtun-peers` ConfigMap. pqtun notices once the
kubelet has refreshed the volume (usually within a minute), with no restart.

**Client end:** an application in the cluster reaching a server outside it.
The application connects to `127.0.0.1:1883`, and the sidecar carries the
connection out:

```yaml
        - name: pqtun
          image: ghcr.io/cb-sigma/pqtun:0.1.0
          args:
            - client
            - -listen
            - "127.0.0.1:1883"            # localhost only: nothing outside the pod reaches the plain side
            - -to
            - "server.example:9443"
            - -pin
            - "pq1uqhna675eplgbhqveliymwfjarrwieekms3rh4ctiekmjcxgax3q"   # the server's fingerprint
          env:
            - { name: PQTUN_KEY, value: /etc/pqtun/key/pqtun.key }
          volumeMounts:
            - { name: key, mountPath: /etc/pqtun/key, readOnly: true }
```

The rest (security context, Secret volume, `fsGroup`) is as on the server
end; see [`examples/kubernetes/client.yaml`](examples/kubernetes/client.yaml).

### As a Go library

`pqtun.Server` and `pqtun.Client` take a `net.Listener` and a function
that decides which fingerprints are allowed, so the tunnel can be built
into a Go program. See the [reference](https://pkg.go.dev/github.com/cB-Sigma/pqtun).

## Features

| Area | Implemented | Not implemented |
|---|---|---|
| Transport | TCP in and out, both directions, half-close passed on, many connections at once | UDP (see the table below), Unix sockets, SOCKS or HTTP CONNECT |
| Key exchange | TLS 1.3 with X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024; everything else refused, and checked again before any byte is forwarded | Pure ML-KEM without a classical half (Go supports MLKEM1024; pqtun keeps hybrids only) |
| Authentication | ML-DSA-65 keys on both ends, signing the TLS 1.3 handshake; peers pinned by SHA-256 of the public key, checked only after the peer has proven it holds the key; peers file read for every connection, failing closed | Hybrid (composite) ML-DSA + Ed25519 signatures, as Go has no composite certificates; revocation lists (remove the line instead) |
| Operation | Logs per connection with key exchange, key type and peer; text or JSON; at most 256 handshakes in progress (`MaxHandshakes`), the rest closed at once; a tunnel cut short reaches the application as a reset, never as a clean end; accept errors such as running out of file descriptors are retried, not fatal; systemd unit with hardening; Docker image; shutdown on SIGTERM | Metrics endpoint; limits on open tunnels per peer or in total; idle timeouts; config file (flags and env files only); Windows service wrapper |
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
  pqtun uses it has had no outside review. Our own review passes and what
  they found are listed in [SECURITY.md](SECURITY.md).
- **Anyone can make the server work.** A server signs its side of the
  handshake before it knows who the client is, as TLS does, so any client can
  cost it an ML-KEM operation and an ML-DSA signature. At most 256 handshakes
  run at once; put a firewall or rate limit in front of a server exposed to
  the internet.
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
SubjectPublicKeyInfo (DER), in lower-case base32 without padding, so its
last character is always `a` or `q`. Other spellings that would decode to
the same bytes are refused. The
self-signed certificate around the key is made afresh at each start; only
the key is pinned.

## Licence

Apache-2.0. A [cB]-Sigma project by [Codebucket Solutions](https://codebuckets.in).
