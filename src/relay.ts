if (typeof (Promise as any).withResolvers !== 'function') {
  (Promise as any).withResolvers = function <T>() {
    let resolve!: (value: T | PromiseLike<T>) => void;
    let reject!: (reason?: any) => void;
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  };
}

import net from 'node:net';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import express from 'express';
import { WebSocketServer, WebSocket } from 'ws';
import { createLibp2p } from 'libp2p';
import { tcp } from '@libp2p/tcp';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { multiaddr } from '@multiformats/multiaddr';
import { generateKeyPair, privateKeyFromProtobuf, privateKeyToProtobuf } from '@libp2p/crypto/keys';
import type { Stream, Connection, PrivateKey } from '@libp2p/interface';
import { SecurityManager } from './security/rateLimiter.js';
import { unwrapOnionLayer } from './security/onionRouter.js';

/**
 * ============================================================================
 * Aeon Aegis - Zero-Trust P2P Relay Node with Multi-Hop Onion & Reverse Tunnel
 * ============================================================================
 */

// Configuration constants
export const RELAY_LISTEN_HOST = process.env.RELAY_LISTEN_HOST || '0.0.0.0';
export const RELAY_P2P_PORT = parseInt(process.env.RELAY_P2P_PORT || '9090', 10);
export const RELAY_CONTROL_PORT = parseInt(process.env.RELAY_CONTROL_PORT || '9091', 10);
export const INGRESS_PORT = parseInt(process.env.INGRESS_PORT || '8081', 10);
export const ORIGIN_HOST = process.env.ORIGIN_HOST || '127.0.0.1';
export const ORIGIN_PORT = parseInt(process.env.ORIGIN_PORT || '8080', 10);
export const TUNNEL_AUTH_TOKEN = process.env.TUNNEL_AUTH_TOKEN || '';
export const VALIDATOR_TOKENS_MAP = parseValidatorTokens(process.env.VALIDATOR_TOKENS || '');
export const VALIDATOR_PEER_ALLOWLIST = new Set(
  (process.env.VALIDATOR_PEER_ALLOWLIST || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

export function parseValidatorTokens(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0 || colonIdx === trimmed.length - 1) continue;
    const slug = trimmed.slice(0, colonIdx).trim();
    const token = trimmed.slice(colonIdx + 1).trim();
    if (slug && token) {
      map.set(slug, token);
    }
  }
  return map;
}

// Protocol Definitions
export const AEON_RELAY_PROTOCOL = '/aeon-aegis/relay/1.0.0';
export const AEON_ONION_PROTOCOL = '/aeon-aegis/onion/1.0.0';
export const AEON_TUNNEL_REGISTER_PROTOCOL = '/aeon-aegis/tunnel/register/1.0.0';
export const AEON_TUNNEL_FORWARD_PROTOCOL = '/aeon-aegis/tunnel/forward/1.0.0';

// X25519 Node Private & Public Keys for Sphinx Onion Decryption
const { privateKey: nodePrivKey, publicKey: nodePubKey } = crypto.generateKeyPairSync('x25519');
export const NODE_IDENTITY_KEY: crypto.KeyObject = nodePrivKey;
export const NODE_PUBLIC_KEY: crypto.KeyObject = nodePubKey;
export const NODE_PUBLIC_KEY_RAW: Buffer = (nodePubKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32);

// Global Security Manager Instance
export const security = new SecurityManager({
  capacity: parseInt(process.env.RATE_LIMIT_CAPACITY || '2000', 10),
  refillRate: parseInt(process.env.RATE_LIMIT_REFILL || '500', 10),
  banThreshold: -100,   // Headroom prior to triggering IP ban
  banDurationMs: 900000 // 15-minute ban duration
});

// Structured logger
export function logJSON(level: 'info' | 'warn' | 'error', event: string, data: Record<string, any> = {}) {
  const logEntry = {
    level,
    timestamp: new Date().toISOString(),
    event,
    ...data
  };
  process.stdout.write(JSON.stringify(logEntry) + '\n');
  return logEntry;
}

// Telemetry & Metrics State
export interface RelayMetrics {
  activeConnections: number;
  totalConnectionsHandled: number;
  totalStreamsProxied: number;
  totalOnionLayersUnwrapped: number;
  totalBytesIn: number;
  totalBytesOut: number;
  handshakeDurationsMs: number[];
  recentErrors: number;
  startTime: number;
}

export const metrics: RelayMetrics = {
  activeConnections: 0,
  totalConnectionsHandled: 0,
  totalStreamsProxied: 0,
  totalOnionLayersUnwrapped: 0,
  totalBytesIn: 0,
  totalBytesOut: 0,
  handshakeDurationsMs: [],
  recentErrors: 0,
  startTime: Date.now()
};

/**
 * Bounded Async Push Queue with max capacity to prevent memory leaks / exhaustion
 */
class AsyncPushQueue<T> implements AsyncIterable<T> {
  private queue: T[] = [];
  private resolvers: ((value: IteratorResult<T>) => void)[] = [];
  private done = false;
  private readonly maxQueueSize: number;

  constructor(maxQueueSize: number = 2048) {
    this.maxQueueSize = maxQueueSize;
  }

  push(value: T) {
    if (this.done) return;
    if (this.resolvers.length > 0) {
      const resolve = this.resolvers.shift()!;
      resolve({ value, done: false });
    } else {
      if (this.queue.length >= this.maxQueueSize) {
        this.queue.shift(); // Evict oldest chunk if receiver is blocked
      }
      this.queue.push(value);
    }
  }

  end() {
    if (this.done) return;
    this.done = true;
    this.queue = [];
    while (this.resolvers.length > 0) {
      const resolve = this.resolvers.shift()!;
      resolve({ value: undefined as any, done: true });
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<T> {
    return {
      next: (): Promise<IteratorResult<T>> => {
        if (this.queue.length > 0) {
          return Promise.resolve({ value: this.queue.shift()!, done: false });
        }
        if (this.done) {
          return Promise.resolve({ value: undefined as any, done: true });
        }
        return new Promise((resolve) => this.resolvers.push(resolve));
      }
    };
  }
}

export interface ValidatorSession {
  slug: string;
  connection: Connection;
  peerId: string;
  target: string;
  registeredAt: number;
}

export const activeValidatorSessions = new Map<string, ValidatorSession>();

/**
 * Selects an active, open validator reverse-tunnel session by slug,
 * or falls back to 'default' / the sole active session in single-validator mode.
 */
export function getActiveValidatorSession(slug?: string): ValidatorSession | null {
  for (const [key, session] of activeValidatorSessions.entries()) {
    if (session.connection.status !== 'open') {
      activeValidatorSessions.delete(key);
    }
  }

  if (slug) {
    return activeValidatorSessions.get(slug) || null;
  }

  const defaultSession = activeValidatorSessions.get('default');
  if (defaultSession) return defaultSession;

  if (activeValidatorSessions.size === 1) {
    return activeValidatorSessions.values().next().value || null;
  }

  return null;
}

function timingSafeTokenMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function authenticateValidatorToken(
  token: string,
  requestedSlug?: string
): { ok: true; slug: string } | { ok: false; reason: string } {
  if (VALIDATOR_TOKENS_MAP.size > 0) {
    let matchedSlug: string | null = null;
    for (const [slug, expectedToken] of VALIDATOR_TOKENS_MAP.entries()) {
      if (timingSafeTokenMatch(token, expectedToken)) {
        matchedSlug = slug;
      }
    }
    if (!matchedSlug) {
      return { ok: false, reason: 'invalid_auth_token' };
    }
    if (requestedSlug && requestedSlug !== matchedSlug) {
      return { ok: false, reason: 'slug_token_mismatch' };
    }
    return { ok: true, slug: matchedSlug };
  }

  if (TUNNEL_AUTH_TOKEN && !timingSafeTokenMatch(token, TUNNEL_AUTH_TOKEN)) {
    return { ok: false, reason: 'invalid_auth_token' };
  }

  return { ok: true, slug: requestedSlug?.trim() || 'default' };
}

/**
 * Bidirectional pipe between a libp2p Stream and a Node.js TCP Socket.
 */
export function pipeStreamAndSocket(
  stream: Stream,
  socket: net.Socket,
  streamId: string,
  initialPayload?: Uint8Array | null,
  onSocketError?: (err: Error) => void,
  initialOutboundToStream?: Uint8Array | null
): void {
  const outboundQueue = new AsyncPushQueue<Uint8Array>(2048);
  let closed = false;

  try {
    socket.setKeepAlive(true, 10_000);
    socket.setNoDelay(true);
  } catch {}

  const safeCloseStream = () => {
    try {
      Promise.resolve((stream as any).close?.()).catch(() => {});
    } catch {}
  };

  const cleanup = () => {
    if (closed) return;
    closed = true;
    outboundQueue.end();
    try {
      if (!socket.destroyed) socket.destroy();
    } catch {}
    safeCloseStream();
  };

  if (initialOutboundToStream && initialOutboundToStream.length > 0) {
    if (typeof (stream as any).send === 'function') {
      Promise.resolve((stream as any).send(initialOutboundToStream)).catch(() => cleanup());
    }
    outboundQueue.push(initialOutboundToStream);
  }

  socket.on('connect', () => {
    if (closed) return;
    if (initialPayload && initialPayload.length > 0) {
      metrics.totalBytesIn += initialPayload.byteLength;
      try {
        socket.write(initialPayload, (err) => {
          if (err) {
            logJSON('error', 'origin_initial_write_failed', { stream_id: streamId, error: err.message });
            cleanup();
          }
        });
      } catch {
        cleanup();
      }
    }
  });

  if (typeof (stream as any).sink === 'function') {
    Promise.resolve((stream as any).sink(outboundQueue)).catch(() => cleanup());
  }

  if (!initialPayload) {
    (async () => {
      try {
        const source = (stream as any).source || stream;
        for await (const chunk of source) {
          if (closed) break;
          const rawData =
            chunk instanceof Uint8Array
              ? chunk
              : chunk && typeof chunk.subarray === 'function'
              ? chunk.subarray()
              : new Uint8Array(chunk);

          metrics.totalBytesIn += rawData.byteLength;
          if (!socket.destroyed && socket.writable) {
            socket.write(rawData, (err) => {
              if (err) cleanup();
            });
          }
        }
        // Clean EOF from stream -> half-close socket write side
        if (!closed && !socket.destroyed && socket.writable) {
          socket.end();
        }
      } catch (err: any) {
        if (!closed) {
          metrics.recentErrors++;
          logJSON('error', 'stream_to_socket_failed', { stream_id: streamId, error: err?.message });
        }
        cleanup();
      }
    })();
  }

  socket.on('data', (data: Buffer) => {
    if (closed) return;
    try {
      metrics.totalBytesOut += data.byteLength;
      const chunk = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
      if (typeof (stream as any).send === 'function') {
        Promise.resolve((stream as any).send(chunk)).catch(() => cleanup());
      }
      outboundQueue.push(chunk);
    } catch (err: any) {
      metrics.recentErrors++;
      logJSON('error', 'socket_to_stream_failed', { stream_id: streamId, error: err?.message });
      cleanup();
    }
  });

  socket.on('end', () => {
    outboundQueue.end();
    safeCloseStream();
    cleanup();
  });

  socket.on('error', (err: Error) => {
    if (!closed) {
      metrics.recentErrors++;
      if (onSocketError) {
        onSocketError(err);
      }
    }
    cleanup();
  });

  socket.on('close', cleanup);
  try {
    stream.addEventListener('close', cleanup);
  } catch {
    cleanup();
  }
}

/**
 * Proxy function: Strips client origin metadata and pipes decrypted payload
 * between libp2p stream and internal origin TCP server (or active validator tunnel).
 */
export function proxyStreamToOrigin(
  stream: Stream,
  _connection: Connection | undefined,
  handshakeDurationMs: number,
  initialPayload?: Uint8Array | null
): void {
  metrics.totalStreamsProxied++;
  const streamId = stream.id;

  logJSON('info', 'stream_proxy_initiated', {
    stream_id: streamId,
    active_connections: metrics.activeConnections,
    handshake_duration_ms: handshakeDurationMs,
    target: `${ORIGIN_HOST}:${ORIGIN_PORT}`,
    action: 'metadata_stripped'
  });

  const originSocket = net.createConnection({ host: ORIGIN_HOST, port: ORIGIN_PORT });
  pipeStreamAndSocket(stream, originSocket, streamId, initialPayload, (err) => {
    logJSON('error', 'origin_socket_error', { stream_id: streamId, error: err.message });
    const errorPayload = Buffer.from(
      'HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\nAeonAegis_OriginUnreachable'
    );
    const errChunk = new Uint8Array(errorPayload.buffer, errorPayload.byteOffset, errorPayload.byteLength);
    if (typeof (stream as any).send === 'function') {
      (stream as any).send(errChunk);
    }
  });
}

/**
 * Loads a deterministic Ed25519 private key from RELAY_PRIVATE_KEY_B64 if set,
 * otherwise generates an ephemeral Ed25519 key with a startup warning.
 */
export async function loadRelayPrivateKey(): Promise<PrivateKey> {
  const b64 = process.env.RELAY_PRIVATE_KEY_B64?.trim();
  if (b64) {
    const raw = Buffer.from(b64, 'base64');
    const key = privateKeyFromProtobuf(new Uint8Array(raw));
    logJSON('info', 'relay_identity_loaded_from_env', { key_type: key.type });
    return key;
  }

  logJSON('warn', 'relay_ephemeral_key_warning', {
    message: 'RELAY_PRIVATE_KEY_B64 not set; generating ephemeral PeerId. Run with --gen-key to generate a permanent RELAY_PRIVATE_KEY_B64.'
  });
  return generateKeyPair('Ed25519');
}

/**
 * Generates a Base64-encoded Ed25519 private key and its corresponding PeerId.
 */
export async function generatePinnedRelayKey(): Promise<{ peer_id: string; RELAY_PRIVATE_KEY_B64: string }> {
  const privateKey = await generateKeyPair('Ed25519');
  const tempNode = await createLibp2p({ privateKey, start: false });
  const peerId = tempNode.peerId.toString();
  const keyB64 = Buffer.from(privateKeyToProtobuf(privateKey)).toString('base64');
  return { peer_id: peerId, RELAY_PRIVATE_KEY_B64: keyB64 };
}

/**
 * Initializes and starts the libp2p Relay Node with Security Enforcement & Multi-Hop Onion Handling.
 */
export async function startRelayNode() {
  const privateKey = await loadRelayPrivateKey();
  const node = await createLibp2p({
    privateKey,
    addresses: {
      listen: [`/ip4/${RELAY_LISTEN_HOST}/tcp/${RELAY_P2P_PORT}`]
    },
    transports: [
      tcp({
        dialOpts: {
          noDelay: true,
          keepAlive: true,
          keepAliveInitialDelay: 10_000
        },
        listenOpts: {
          noDelay: true,
          keepAlive: true,
          keepAliveInitialDelay: 10_000
        }
      })
    ],
    connectionEncrypters: [noise()],
    streamMuxers: [
      yamux({
        maxInboundStreams: 4096,
        maxOutboundStreams: 4096
      })
    ],
    connectionManager: {
      dialTimeout: 20_000,
      addressDialTimeout: 15_000,
      inboundUpgradeTimeout: 20_000
    }
  });

  const connectionHandshakeStart = new Map<string, number>();

  node.addEventListener('connection:open', (event) => {
    const conn = event.detail;
    const now = Date.now();
    metrics.activeConnections++;
    metrics.totalConnectionsHandled++;

    const startTime = connectionHandshakeStart.get(conn.id) || now;
    const handshakeDurationMs = Math.max(1, now - startTime);
    metrics.handshakeDurationsMs.push(handshakeDurationMs);

    if (metrics.handshakeDurationsMs.length > 500) {
      metrics.handshakeDurationsMs.shift();
    }

    logJSON('info', 'noise_connection_opened', {
      connection_id: conn.id,
      active_connections: metrics.activeConnections,
      handshake_duration_ms: handshakeDurationMs,
      total_connections: metrics.totalConnectionsHandled
    });
  });

  node.addEventListener('connection:close', (event) => {
    const conn = event.detail;
    metrics.activeConnections = Math.max(0, metrics.activeConnections - 1);
    connectionHandshakeStart.delete(conn.id);

    for (const [slug, session] of activeValidatorSessions.entries()) {
      if (session.connection.id === conn.id) {
        activeValidatorSessions.delete(slug);
        logJSON('warn', 'validator_tunnel_disconnected', {
          connection_id: conn.id,
          validator_slug: slug,
          peer_id: session.peerId,
          remaining_tunnels: activeValidatorSessions.size
        });
      }
    }

    logJSON('info', 'connection_closed', {
      connection_id: conn.id,
      active_connections: metrics.activeConnections
    });
  });

  // Validator Reverse-Tunnel Registration Handler
  node.handle(AEON_TUNNEL_REGISTER_PROTOCOL, async (arg1: any, arg2?: any) => {
    const stream: Stream = arg1?.stream || arg1;
    const connection: Connection | undefined = arg1?.connection || arg2;

    const respondAndClose = async (payload: Record<string, unknown>) => {
      const encoded = Buffer.from(JSON.stringify(payload) + '\n', 'utf8');
      const chunk = new Uint8Array(encoded.buffer, encoded.byteOffset, encoded.byteLength);
      try {
        if (typeof (stream as any).send === 'function') {
          await (stream as any).send(chunk);
        } else if (typeof (stream as any).sink === 'function') {
          await (stream as any).sink((async function* () { yield chunk; })());
        }
      } catch {}
      try {
        Promise.resolve((stream as any).close?.()).catch(() => {});
      } catch {}
    };

    try {
      if (!connection) {
        await respondAndClose({ status: 'rejected', reason: 'missing_connection' });
        return;
      }

      const peerId = connection.remotePeer.toString();
      const source = (stream as any).source || stream;
      const chunks: Uint8Array[] = [];
      for await (const chunk of source) {
        chunks.push(chunk instanceof Uint8Array ? chunk : chunk.subarray());
        break;
      }

      let regPayload: { token?: string; target?: string; heartbeat?: boolean; slug?: string } = {};
      if (chunks.length > 0) {
        regPayload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      }

      if (VALIDATOR_PEER_ALLOWLIST.size > 0 && !VALIDATOR_PEER_ALLOWLIST.has(peerId)) {
        logJSON('warn', 'validator_tunnel_rejected_peer', { peer_id: peerId });
        await respondAndClose({ status: 'rejected', reason: 'peer_not_allowlisted' });
        return;
      }

      const auth = authenticateValidatorToken(regPayload.token || '', regPayload.slug);
      if (!auth.ok) {
        logJSON('warn', 'validator_tunnel_rejected_token', { peer_id: peerId, reason: auth.reason });
        await respondAndClose({ status: 'rejected', reason: auth.reason });
        return;
      }

      const assignedSlug = auth.slug;
      activeValidatorSessions.set(assignedSlug, {
        slug: assignedSlug,
        connection,
        peerId,
        target: regPayload.target || 'local-validator',
        registeredAt: Date.now()
      });

      if (!regPayload.heartbeat) {
        logJSON('info', 'validator_tunnel_registered', {
          connection_id: connection.id,
          validator_slug: assignedSlug,
          peer_id: peerId,
          target: regPayload.target || 'local-validator',
          active_tunnels: activeValidatorSessions.size
        });
      }

      await respondAndClose({
        status: 'registered',
        slug: assignedSlug,
        peerId,
        ingressPort: INGRESS_PORT
      });
    } catch (err: any) {
      logJSON('error', 'validator_tunnel_register_error', { error: err?.message });
      try {
        Promise.resolve((stream as any).reset?.()).catch(() => {});
      } catch {}
    }
  }, {
    maxInboundStreams: 128,
    maxOutboundStreams: 128
  });

  // Standard Direct P2P Relay Handler
  node.handle(AEON_RELAY_PROTOCOL, (arg1: any, arg2?: any) => {
    const stream: Stream = arg1?.stream || arg1;
    const connection: Connection | undefined = arg1?.connection || arg2;

    let remoteIP = '127.0.0.1';
    try {
      if (connection && connection.remoteAddr) {
        const parts = connection.remoteAddr.toString().split('/');
        const ipIdx = parts.findIndex((p: string) => p === 'ip4' || p === 'ip6');
        if (ipIdx !== -1 && parts[ipIdx + 1]) {
          remoteIP = parts[ipIdx + 1];
        }
      }
    } catch {
      remoteIP = '127.0.0.1';
    }

    const check = security.isAllowed(remoteIP);
    if (!check.allowed) {
      logJSON('warn', 'security_stream_blocked', {
        stream_id: stream.id,
        remote_ip: remoteIP,
        reason: check.reason,
        reputation_score: check.score
      });
      try {
        (stream as any).reset?.();
      } catch {}
      return;
    }

    const durations = metrics.handshakeDurationsMs;
    const latestHandshake = durations.length > 0 ? durations[durations.length - 1] : 0;
    proxyStreamToOrigin(stream, connection, latestHandshake);
  }, {
    maxInboundStreams: 4096,
    maxOutboundStreams: 4096
  });

  // Multi-Hop Sphinx Onion Protocol Handler
  node.handle(AEON_ONION_PROTOCOL, async (arg1: any, arg2?: any) => {
    const stream: Stream = arg1?.stream || arg1;
    const connection: Connection | undefined = arg1?.connection || arg2;

    try {
      const chunks: Uint8Array[] = [];
      const source = (stream as any).source || stream;

      for await (const chunk of source) {
        chunks.push(chunk instanceof Uint8Array ? chunk : chunk.subarray());
        break; // Read initial encrypted onion frame
      }

      const rawOnionFrame = Buffer.concat(chunks);
      
      // Peel single layer using node's identity private key
      const unwrapped = unwrapOnionLayer(NODE_IDENTITY_KEY, rawOnionFrame);
      metrics.totalOnionLayersUnwrapped++;

      if (unwrapped.isExit) {
        logJSON('info', 'onion_circuit_exit_reached', {
          action: 'proxy_to_validator',
          destination: unwrapped.nextHopAddress
        });
        
        // Final Egress Node: Proxy inner decrypted payload directly to origin
        proxyStreamToOrigin(stream, connection, 0, unwrapped.innerPayload);
      } else {
        logJSON('info', 'onion_circuit_forwarding', {
          action: 'relay_to_next_hop',
          next_hop: unwrapped.nextHopAddress
        });

        // Forward inner encrypted payload to next hop
        const nextHopAddr = multiaddr(unwrapped.nextHopAddress);
        const outboundStream = await node.dialProtocol(nextHopAddr as any, AEON_ONION_PROTOCOL);

        if (typeof (outboundStream as any).sink === 'function') {
          await (outboundStream as any).sink(
            (async function* () {
              yield unwrapped.innerPayload;
            })()
          );
        } else if (typeof (outboundStream as any).send === 'function') {
          await (outboundStream as any).send(unwrapped.innerPayload);
        }
      }
    } catch (err: any) {
      metrics.recentErrors++;
      logJSON('error', 'onion_layer_unwrap_failed', { error: err?.message });
      try {
        (stream as any).reset?.();
      } catch {}
    }
  }, {
    maxInboundStreams: 4096,
    maxOutboundStreams: 4096
  });

  return node;
}

interface ParsedIngressPacket {
  isHttp: boolean;
  slug?: string;
  payload: Buffer;
}

/**
 * Inspects the initial HTTP request line and headers for /v/<slug> path prefix
 * or X-Aeon-Validator header, stripping /v/<slug> when present.
 */
export function parseIngressRouting(rawBuffer: Buffer): ParsedIngressPacket {
  const headerEnd = rawBuffer.indexOf('\r\n\r\n');
  const firstLineEnd = rawBuffer.indexOf('\r\n');
  if (firstLineEnd === -1) {
    return { isHttp: false, payload: rawBuffer };
  }

  const firstLine = rawBuffer.subarray(0, firstLineEnd).toString('latin1');
  const reqMatch = firstLine.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+(HTTP\/\d\.\d)$/);
  if (!reqMatch) {
    return { isHttp: false, payload: rawBuffer };
  }

  const [, method, rawPath, httpVersion] = reqMatch;
  let rewrittenFirstLine = firstLine;
  let slug: string | undefined;

  const pathMatch = rawPath.match(/^\/v\/([^/?#]+)((?:[/?#].*)?)$/);
  if (pathMatch) {
    slug = pathMatch[1];
    const rest = pathMatch[2] || '';
    const rewrittenPath = !rest ? '/' : rest.startsWith('/') ? rest : `/${rest}`;
    rewrittenFirstLine = `${method} ${rewrittenPath} ${httpVersion}`;
  }

  const headersBuf = headerEnd !== -1
    ? rawBuffer.subarray(firstLineEnd + 2, headerEnd)
    : rawBuffer.subarray(firstLineEnd + 2);
  let headersStr = headersBuf.toString('latin1');

  if (!slug) {
    const headerMatch = headersStr.match(/^x-aeon-validator:\s*([^\r\n]+)/im);
    if (headerMatch && headerMatch[1]) {
      slug = headerMatch[1].trim();
    }
  }

  // Force Connection: close on non-Upgrade HTTP requests so keep-alive pools
  // cannot leak subsequent requests across different validator tenants.
  const isUpgrade = /^upgrade:\s*/im.test(headersStr);
  if (!isUpgrade && headerEnd !== -1) {
    if (/^connection:\s*[^\r\n]+/im.test(headersStr)) {
      headersStr = headersStr.replace(/^connection:\s*[^\r\n]+/im, 'Connection: close');
    } else {
      headersStr = headersStr.length > 0 ? `${headersStr}\r\nConnection: close` : 'Connection: close';
    }
    const rebuilt = Buffer.concat([
      Buffer.from(`${rewrittenFirstLine}\r\n${headersStr}\r\n\r\n`, 'latin1'),
      rawBuffer.subarray(headerEnd + 4)
    ]);
    return { isHttp: true, slug, payload: rebuilt };
  }

  if (rewrittenFirstLine !== firstLine) {
    const payload = Buffer.concat([Buffer.from(rewrittenFirstLine, 'latin1'), rawBuffer.subarray(firstLineEnd)]);
    return { isHttp: true, slug, payload };
  }

  return { isHttp: true, slug, payload: rawBuffer };
}

/**
 * Public Ingress TCP/HTTP Proxy Listener.
 * Accepts external RPC/P2P connections on INGRESS_PORT and multiplexes them
 * over an active validator Noise+Yamux reverse-tunnel session.
 */
export function startIngressProxy(): net.Server {
  const server = net.createServer((clientSocket) => {
    // Prevent uncaught socket errors if the external client disconnects mid-handshake
    clientSocket.on('error', () => {});
    try {
      clientSocket.setKeepAlive(true, 10_000);
      clientSocket.setNoDelay(true);
    } catch {}

    const remoteIP = clientSocket.remoteAddress || '127.0.0.1';
    const check = security.isAllowed(remoteIP);

    if (!check.allowed) {
      logJSON('warn', 'ingress_connection_blocked', {
        remote_ip: remoteIP,
        reason: check.reason,
        reputation_score: check.score
      });
      clientSocket.destroy();
      return;
    }

    // Prune closed sessions before checking availability
    getActiveValidatorSession();
    if (activeValidatorSessions.size === 0) {
      clientSocket.end(
        'HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nAeonAegis_NoValidatorTunnel'
      );
      return;
    }

    const bufferedChunks: Buffer[] = [];
    let bufferedBytes = 0;
    let routed = false;
    const MAX_INSPECT_BYTES = 16 * 1024;

    const inspectTimer = setTimeout(() => {
      if (!routed) {
        cleanupListeners();
        if (!clientSocket.destroyed) {
          clientSocket.end(
            'HTTP/1.1 408 Request Timeout\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\nAeonAegis_IngressTimeout'
          );
        }
      }
    }, 5000);
    if (typeof inspectTimer.unref === 'function') inspectTimer.unref();

    const onInitialData = async (chunk: Buffer) => {
      if (routed) return;
      bufferedChunks.push(chunk);
      bufferedBytes += chunk.byteLength;

      const combined = Buffer.concat(bufferedChunks);
      const hasHeaderEnd = combined.includes('\r\n\r\n');
      const firstLineEnd = combined.indexOf('\r\n');
      const looksHttp = firstLineEnd === -1
        ? /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/.test(combined.toString('latin1'))
        : /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\/\d\.\d/.test(combined.subarray(0, firstLineEnd).toString('latin1'));

      // Wait for full HTTP headers if it looks like HTTP and is under 16KB
      if (looksHttp && !hasHeaderEnd && bufferedBytes < MAX_INSPECT_BYTES) {
        return;
      }

      routed = true;
      clearTimeout(inspectTimer);
      cleanupListeners();
      clientSocket.pause();

      const parsed = parseIngressRouting(combined);
      const session = getActiveValidatorSession(parsed.slug);

      if (!session) {
        if (parsed.slug) {
          clientSocket.end(
            'HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 26\r\nConnection: close\r\n\r\nAeonAegis_UnknownValidator'
          );
        } else {
          clientSocket.end(
            'HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nAeonAegis_NoValidatorTunnel'
          );
        }
        return;
      }

      const streamId = `ingress-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

      try {
        const tunnelStream = await session.connection.newStream(AEON_TUNNEL_FORWARD_PROTOCOL, {
          maxOutboundStreams: 4096
        });

        metrics.totalStreamsProxied++;
        logJSON('info', 'ingress_stream_tunneled', {
          stream_id: streamId,
          validator_slug: session.slug,
          validator_peer: session.peerId,
          active_tunnels: activeValidatorSessions.size
        });

        const initialOutbound = new Uint8Array(
          parsed.payload.buffer,
          parsed.payload.byteOffset,
          parsed.payload.byteLength
        );
        pipeStreamAndSocket(tunnelStream, clientSocket, streamId, null, undefined, initialOutbound);
        clientSocket.resume();
      } catch (err: any) {
        metrics.recentErrors++;
        logJSON('error', 'ingress_tunnel_open_failed', {
          stream_id: streamId,
          validator_slug: session.slug,
          validator_peer: session.peerId,
          error: err?.message
        });
        if (!clientSocket.destroyed) {
          clientSocket.end(
            'HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nAeonAegis_TunnelUnreachable'
          );
        }
      }
    };

    const onEarlyClose = () => {
      clearTimeout(inspectTimer);
      cleanupListeners();
    };

    const cleanupListeners = () => {
      clientSocket.removeListener('data', onInitialData);
      clientSocket.removeListener('close', onEarlyClose);
      clientSocket.removeListener('end', onEarlyClose);
    };

    clientSocket.on('data', onInitialData);
    clientSocket.on('close', onEarlyClose);
    clientSocket.on('end', onEarlyClose);
  });

  server.on('error', (err: NodeJS.ErrnoException) => {
    logJSON('warn', 'ingress_proxy_error', { port: INGRESS_PORT, host: RELAY_LISTEN_HOST, error: err.message });
  });

  server.listen(INGRESS_PORT, RELAY_LISTEN_HOST, () => {
    logJSON('info', 'ingress_proxy_started', {
      port: INGRESS_PORT,
      bind_host: RELAY_LISTEN_HOST,
      mode: 'noise_yamux_reverse_tunnel'
    });
  });

  return server;
}

function resolveOpenSSLBinary(): string {
  try {
    execSync('openssl version', { stdio: 'ignore' });
    return 'openssl';
  } catch {
    if (process.platform === 'win32') {
      const winCandidates = [
        'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
        'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe',
        'C:\\msys64\\usr\\bin\\openssl.exe'
      ];
      for (const candidate of winCandidates) {
        if (fs.existsSync(candidate)) return `"${candidate}"`;
      }
    }
    throw new Error('OpenSSL binary not found for runtime mTLS certificate generation.');
  }
}

/**
 * Ensures mTLS certificates exist in certsDir (/app/certs in Docker).
 * 1. If TLS_CA_CERT_B64, TLS_SERVER_CERT_B64, and TLS_SERVER_KEY_B64 are set,
 *    decodes and writes them to ca.crt, server.crt, and server.key.
 * 2. Otherwise, if any of the three files is missing, auto-generates fresh
 *    self-signed CA + server certificates at runtime.
 */
export function ensureControlPlaneCerts(certsDir: string): void {
  fs.mkdirSync(certsDir, { recursive: true });

  const caPath = path.join(certsDir, 'ca.crt');
  const certPath = path.join(certsDir, 'server.crt');
  const keyPath = path.join(certsDir, 'server.key');

  const caB64 = process.env.TLS_CA_CERT_B64?.trim();
  const certB64 = process.env.TLS_SERVER_CERT_B64?.trim();
  const keyB64 = process.env.TLS_SERVER_KEY_B64?.trim();

  if (caB64 && certB64 && keyB64) {
    fs.writeFileSync(caPath, Buffer.from(caB64, 'base64'));
    fs.writeFileSync(certPath, Buffer.from(certB64, 'base64'));
    fs.writeFileSync(keyPath, Buffer.from(keyB64, 'base64'), { mode: 0o600 });
    logJSON('info', 'mtls_certs_loaded_from_env', { certs_dir: certsDir });
    return;
  }

  if (fs.existsSync(caPath) && fs.existsSync(certPath) && fs.existsSync(keyPath)) {
    return;
  }

  const openssl = resolveOpenSSLBinary();
  const caKeyPath = path.join(certsDir, 'ca.key');
  const csrPath = path.join(certsDir, 'server.csr');
  const sanCnfPath = path.join(certsDir, 'server_san.cnf');

  const sanConfig = [
    '[req]',
    'distinguished_name = req_distinguished_name',
    'req_extensions = v3_req',
    'prompt = no',
    '[req_distinguished_name]',
    'C = US',
    'O = Aeon Aegis Network',
    'CN = relay.aeon-aegis.internal',
    '[v3_req]',
    'keyUsage = critical, digitalSignature, keyEncipherment',
    'extendedKeyUsage = serverAuth',
    'subjectAltName = @alt_names',
    '[alt_names]',
    'DNS.1 = localhost',
    'DNS.2 = relay.aeon-aegis.internal',
    'IP.1 = 127.0.0.1'
  ].join('\n');

  fs.writeFileSync(sanCnfPath, sanConfig);

  try {
    execSync(
      `${openssl} req -x509 -newkey rsa:2048 -nodes -days 3650 ` +
      `-keyout "${caKeyPath}" -out "${caPath}" ` +
      `-subj "/C=US/O=Aeon Aegis/OU=Runtime CA/CN=AeonAegisRuntimeCA"`,
      { stdio: 'ignore' }
    );
    execSync(
      `${openssl} req -newkey rsa:2048 -nodes ` +
      `-keyout "${keyPath}" -out "${csrPath}" -config "${sanCnfPath}"`,
      { stdio: 'ignore' }
    );
    execSync(
      `${openssl} x509 -req -days 825 -in "${csrPath}" ` +
      `-CA "${caPath}" -CAkey "${caKeyPath}" -CAcreateserial ` +
      `-out "${certPath}" -extfile "${sanCnfPath}" -extensions v3_req`,
      { stdio: 'ignore' }
    );
    fs.chmodSync(keyPath, 0o600);
    logJSON('info', 'mtls_certs_autogenerated', { certs_dir: certsDir });
  } finally {
    for (const tmp of [csrPath, sanCnfPath]) {
      try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch {}
    }
  }
}

/**
 * Control plane for health checks, security metrics, and telemetry protected by strict mTLS.
 */
export function startControlPlane(libp2pNode: any) {
  const app = express();
  app.use(express.json());

  // Ensure and load PKI Certificates (/app/certs in Docker, ./certs locally)
  const certsDir = path.join(process.cwd(), 'certs');
  ensureControlPlaneCerts(certsDir);
  const ca = fs.readFileSync(path.join(certsDir, 'ca.crt'));
  const cert = fs.readFileSync(path.join(certsDir, 'server.crt'));
  const key = fs.readFileSync(path.join(certsDir, 'server.key'));

  app.get('/health', (_req, res) => {
    res.json({
      status: 'healthy',
      service: 'aeon-aegis-relay',
      mtls_status: 'enforced',
      active_validator_tunnels: activeValidatorSessions.size,
      uptime_seconds: Math.floor((Date.now() - metrics.startTime) / 1000),
      timestamp: new Date().toISOString()
    });
  });

  app.get('/metrics', (req, res) => {
    const clientCert = (req.socket as any).getPeerCertificate?.();
    const clientCN = clientCert?.subject?.CN || 'unknown';

    const durations = metrics.handshakeDurationsMs;
    const avgHandshake = durations.length > 0
      ? (durations.reduce((a, b) => a + b, 0) / durations.length).toFixed(2)
      : '0.00';

    res.json({
      authenticated_client_cn: clientCN,
      active_connections: metrics.activeConnections,
      active_validator_tunnels: activeValidatorSessions.size,
      total_connections: metrics.totalConnectionsHandled,
      total_streams_proxied: metrics.totalStreamsProxied,
      total_onion_layers_unwrapped: metrics.totalOnionLayersUnwrapped,
      total_bytes_in: metrics.totalBytesIn,
      total_bytes_out: metrics.totalBytesOut,
      avg_noise_handshake_ms: parseFloat(avgHandshake),
      security: security.getMetrics(),
      peer_id: libp2pNode.peerId.toString(),
      onion_public_key: NODE_PUBLIC_KEY_RAW.toString('hex'),
      listen_addresses: libp2pNode.getMultiaddrs().map((a: any) => a.toString())
    });
  });

  // Instantiate HTTPS Server with mandatory Mutual TLS
  const server = https.createServer(
    {
      key,
      cert,
      ca,
      requestCert: true,          // Require client certificate
      rejectUnauthorized: true     // Drop unauthenticated TLS connections
    },
    app
  );

  const wss = new WebSocketServer({ server, path: '/control/ws' });

  wss.on('connection', (ws: WebSocket, req) => {
    const clientCert = (req.socket as any).getPeerCertificate?.();
    const clientCN = clientCert?.subject?.CN || 'authenticated_client';

    logJSON('info', 'control_ws_client_connected', { client_cn: clientCN });

    ws.send(JSON.stringify({
      type: 'SNAPSHOT',
      authenticated_client: clientCN,
      metrics,
      security: security.getMetrics(),
      timestamp: new Date().toISOString()
    }));

    const interval = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({
          type: 'METRICS_UPDATE',
          activeConnections: metrics.activeConnections,
          bytesIn: metrics.totalBytesIn,
          bytesOut: metrics.totalBytesOut,
          security: security.getMetrics(),
          timestamp: new Date().toISOString()
        }));
      }
    }, 1000);

    ws.on('close', () => {
      clearInterval(interval);
      logJSON('info', 'control_ws_client_disconnected', { client_cn: clientCN });
    });
  });

  server.listen(RELAY_CONTROL_PORT, RELAY_LISTEN_HOST, () => {
    logJSON('info', 'control_plane_started', {
      port: RELAY_CONTROL_PORT,
      bind_host: RELAY_LISTEN_HOST,
      mtls: true,
      health_endpoint: `https://${RELAY_LISTEN_HOST}:${RELAY_CONTROL_PORT}/health`,
      metrics_endpoint: `https://${RELAY_LISTEN_HOST}:${RELAY_CONTROL_PORT}/metrics`,
      ws_endpoint: `wss://${RELAY_LISTEN_HOST}:${RELAY_CONTROL_PORT}/control/ws`
    });
  });

  return server;
}

/**
 * Main execution entry point
 */
async function main() {
  if (process.argv.includes('--gen-key')) {
    const generated = await generatePinnedRelayKey();
    console.log(JSON.stringify(generated, null, 2));
    process.exit(0);
  }

  logJSON('info', 'relay_node_initializing', {
    listen_host: RELAY_LISTEN_HOST,
    p2p_port: RELAY_P2P_PORT,
    control_port: RELAY_CONTROL_PORT,
    ingress_port: INGRESS_PORT,
    target_origin: `${ORIGIN_HOST}:${ORIGIN_PORT}`
  });

  const node = await startRelayNode();
  await node.start();

  const listenAddrs = node.getMultiaddrs().map(a => a.toString());
  logJSON('info', 'relay_node_online', {
    peer_id: node.peerId.toString(),
    onion_public_key: NODE_PUBLIC_KEY_RAW.toString('hex'),
    listen_addresses: listenAddrs,
    encryption: 'Noise + Sphinx Onion',
    protocols: [
      AEON_RELAY_PROTOCOL,
      AEON_ONION_PROTOCOL,
      AEON_TUNNEL_REGISTER_PROTOCOL,
      AEON_TUNNEL_FORWARD_PROTOCOL
    ]
  });

  const controlServer = startControlPlane(node);
  const ingressServer = startIngressProxy();

  const shutdown = async () => {
    logJSON('info', 'relay_node_shutting_down');
    try {
      ingressServer.close();
      controlServer.close();
      await node.stop();
    } catch (err: any) {
      logJSON('error', 'shutdown_error', { error: err?.message });
    }
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (process.argv[1] && (process.argv[1].endsWith('relay.ts') || process.argv[1].endsWith('relay.js'))) {
  main().catch((err) => {
    logJSON('error', 'relay_node_fatal_error', {
      error: err?.message,
      stack: err?.stack
    });
    process.exit(1);
  });
}