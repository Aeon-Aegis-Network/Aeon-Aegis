# Aeon Aegis 🛡️

Aeon Aegis is a low-latency, multi-tenant zero-trust reverse-tunneling relay engineered to shield blockchain validators and public RPC nodes from direct IP exposure and volumetric DDoS attacks—without opening any inbound firewall ports on bare-metal or cloud hosts.

---

## 🏛️ Reverse-Tunnel & Multi-Overlay Security Architecture

Instead of exposing a validator's real IP address or requiring inbound firewall rules, the lightweight Aeon Aegis Validator Connector (`src/client.ts`) dials **outbound** to a decentralized Akash edge relay over an encrypted `Noise + Yamux` multiplexed TCP tunnel:

```text
+-----------------------------------------------------------------------------------+
|                        PUBLIC RPC CLIENT / PEER NETWORK                           |
+-----------------------------------------------------------------------------------+
                                          │
                                          ▼  [Ingress Proxy | Port 8080 | /v/<validator-slug>/...]
+-----------------------------------------------------------------------------------+
|                        AEON AEGIS EDGE RELAY (AKASH NODE)                         |
|  - Masks Origin Validator IP behind Ephemeral Edge Infrastructure                 |
|  - Constant-Time Token Auth (VALIDATOR_TOKENS) & Per-Tenant Stream Isolation      |
|  - Strict Mutual TLS Control & Telemetry Plane (Port 9091)                        |
+-----------------------------------------------------------------------------------+
                                          │
                                          ▲  [Outbound-Only Noise + Yamux Tunnel | Port 9090]
                                          │  (10s Heartbeat + TCP KeepAlive + Auto-Reconnect)
+-----------------------------------------------------------------------------------+
|                      VALIDATOR / SENTRY HOST (ZERO INBOUND PORTS)                 |
|  - Runs Lightweight CLI Connector (dist/src/client.js)                            |
|  - Forwards Multiplexed Streams to Loopback RPC / P2P (127.0.0.1:26657)           |
+-----------------------------------------------------------------------------------+
```

---

## 🔐 Security & Multi-Tenant Guarantees

* **Zero Inbound Firewall Exposure:** Validators initiate outbound-only TCP connections to the relay (`port 9090`). Zero inbound ports are opened on your bare-metal or sentry server.
* **Noise + Sphinx Onion Cryptography:** Transport encryption uses `libp2p` Noise (`X25519` + `ChaCha20-Poly1305`) alongside Sphinx multi-hop onion framing (`/aeon-aegis/onion/1.0.0`) with HKDF-SHA256 key derivation and explicit secret zeroization.
* **Deterministic Relay Identity (`RELAY_PRIVATE_KEY_B64`):** Relays load a pinned Ed25519 identity key (`--gen-key`) so Peer IDs remain static across container restarts and pod rescheduling.
* **Multi-Tenant Validator Isolation (`VALIDATOR_TOKENS`):** A single relay concurrently isolates multiple validator tenants (`slug:token`), routing `/v/<slug>/...` or `X-Aeon-Validator: <slug>` requests strictly down each validator's dedicated Yamux multiplexer with `Connection: close` boundary enforcement.
* **Mutual TLS (mTLS) Control Plane (`port 9091`):** Exposes `GET /health`, `GET /metrics`, and `WSS /control/ws` protected by Root CA X.509 client certificate verification (`rejectUnauthorized: true`).

---

## 🚀 Validator Quickstart (3-Command Onboarding)

Run the connector alongside any CometBFT/Tendermint, Solana, or EVM sentry/RPC node:

### 1. Build the Connector

```bash
git clone [https://github.com/CrushioDarhk/Aeon-Aegis.git](https://github.com/CrushioDarhk/Aeon-Aegis.git)
cd Aeon-Aegis
npm ci --omit=dev && npm run build
```

### 2. Connect Your Node (Outbound-Only)

```bash
node dist/src/client.js \
  --relay /dns4/<RELAY_HOST>/tcp/<RELAY_9090_PORT>/p2p/<RELAY_PEER_ID> \
  --target 127.0.0.1:26657 \
  --token <YOUR_VALIDATOR_TOKEN>
```

### 3. Verify Your Masked Public Endpoint

Once `validator_tunnel_active` is logged, external peers and RPC consumers can query your node via the relay's masked ingress without ever seeing your host IP:

```bash
curl http://<RELAY_HOST>:<RELAY_8080_PORT>/v/<YOUR_VALIDATOR_SLUG>/status
```

---

## 🛠️ Running a Self-Hosted Relay & Benchmark Suite

### Generate a Pinned Relay Identity

```bash
npm install && npm run build
node dist/src/relay.js --gen-key
```

### Start Relay Locally (Multi-Tenant Mode)

```bash
RELAY_PRIVATE_KEY_B64=<YOUR_KEY> \
VALIDATOR_TOKENS="val-a:token-alpha,val-b:token-beta" \
node dist/src/relay.js
```

### Run Verification & Benchmark Suites

```bash
# Multi-tenant cross-stream isolation test
node dist/tests/multiTenant.js

# 100-request concurrent end-to-end throughput & mTLS benchmark
npm run benchmark
```

---

## ⚡ Verified Benchmark Summary

| Benchmark Metric | Measured Result | Verification Status |
| :--- | :--- | :--- |
| **Concurrent Request Success** | `100 / 100` Requests (`0` Drops) | **100.00% PASSED** |
| **Multi-Tenant Stream Isolation** | Concurrent `val-a` & `val-b` Tunnels | **ZERO LEAKAGE** |
| **Tunnel KeepAlive & Failover** | 10s Heartbeat + TCP `keepAlive` | **VERIFIED** |
| **mTLS Control Plane** | X.509 Mutual Auth (`port 9091`) | **VERIFIED** |
| **Memory Footprint** | `<256 MB` RAM (`node:22-alpine`) | **PASSED** |

---

## ☁️ Akash Network SDL (`deploy.sdl`)

Pull the verified container image (`docker pull ghcr.io/aeon-aegis-network/aeon-aegis:latest` or pin a specific commit tag such as `:sha-affd4d1`) and deploy on Akash Network:

```yaml
version: "2.0"

services:
  aeon-relay:
    image: ghcr.io/aeon-aegis-network/aeon-aegis:latest
    expose:
      - port: 8080
        as: 8080
        proto: tcp
        to:
          - global: true
      - port: 9090
        as: 9090
        proto: tcp
        to:
          - global: true
      - port: 9091
        as: 9091
        proto: tcp
        to:
          - global: true
    env:
      - NODE_ENV=production
      - RELAY_LISTEN_HOST=0.0.0.0
      - INGRESS_PORT=8080
      - RELAY_P2P_PORT=9090
      - RELAY_CONTROL_PORT=9091
      - RELAY_PRIVATE_KEY_B64=<PINNED_ED25519_PRIVATE_KEY>
      - VALIDATOR_TOKENS=<SLUG1:TOKEN1,SLUG2:TOKEN2>

profiles:
  compute:
    aeon-relay:
      resources:
        cpu:
          units: 0.5
        memory:
          size: 512Mi
        storage:
          size: 2Gi
  placement:
    akash:
      pricing:
        aeon-relay:
          denom: uact
          amount: 10000

deployment:
  aeon-relay:
    akash:
      profile: aeon-relay
      count: 1
```

---

## 🤝 Validator Onboarding & Trial Access

Interested in benchmarking Aeon Aegis in front of a testnet or secondary sentry node (14-day free evaluation, zero inbound firewall ports)?

* **Request a Dedicated Trial Token:** `cortex.relay.sec@gmail.com`
* **Maintainer:** Muhammad L. S. — Systems Architect, Aeon Aegis Network