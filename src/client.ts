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
import { createLibp2p } from 'libp2p';
import { tcp } from '@libp2p/tcp';
import { noise } from '@chainsafe/libp2p-noise';
import { yamux } from '@chainsafe/libp2p-yamux';
import { multiaddr } from '@multiformats/multiaddr';
import type { Stream, Connection } from '@libp2p/interface';
import {
  AEON_TUNNEL_REGISTER_PROTOCOL,
  AEON_TUNNEL_FORWARD_PROTOCOL,
  logJSON,
  pipeStreamAndSocket
} from './relay.js';

/**
 * ============================================================================
 * Aeon Aegis - Standalone Validator Reverse-Tunnel Connector CLI
 * ============================================================================
 * Dials out to an Akash Relay over Noise + Yamux and forwards incoming
 * multiplexed streams from the relay directly to the local validator port.
 */

interface ClientConfig {
  relayMultiaddr: string;
  targetHost: string;
  targetPort: number;
  authToken: string;
}

function printUsage(): void {
  console.error(
    [
      'Usage: node dist/src/client.js --relay <MULTIADDR> --target <HOST:PORT> [--token <TOKEN>]',
      '',
      'Options:',
      '  --relay   Relay multiaddr (e.g. /ip4/provider.akash.pub/tcp/30719/p2p/<PEER_ID>)',
      '  --target  Local validator RPC/P2P endpoint (e.g. 127.0.0.1:26657 or 127.0.0.1:8899)',
      '  --token   Optional shared auth token matching relay TUNNEL_AUTH_TOKEN',
      '  --help    Show this help message'
    ].join('\n')
  );
}

function parseArgs(argv: string[]): ClientConfig {
  let relayMultiaddr = process.env.RELAY_MULTIADDR || '';
  let targetRaw = process.env.VALIDATOR_TARGET || '';
  let authToken = process.env.TUNNEL_AUTH_TOKEN || '';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      printUsage();
      process.exit(0);
    } else if (arg === '--relay' && argv[i + 1]) {
      relayMultiaddr = argv[++i];
    } else if (arg === '--target' && argv[i + 1]) {
      targetRaw = argv[++i];
    } else if (arg === '--token' && argv[i + 1]) {
      authToken = argv[++i];
    }
  }

  if (!relayMultiaddr || !targetRaw) {
    printUsage();
    process.exit(1);
  }

  const lastColon = targetRaw.lastIndexOf(':');
  if (lastColon <= 0 || lastColon === targetRaw.length - 1) {
    console.error(`Invalid --target "${targetRaw}". Expected <HOST:PORT>, e.g. 127.0.0.1:26657`);
    process.exit(1);
  }

  const targetHost = targetRaw.slice(0, lastColon);
  const targetPort = parseInt(targetRaw.slice(lastColon + 1), 10);
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    console.error(`Invalid target port in "${targetRaw}".`);
    process.exit(1);
  }

  return { relayMultiaddr, targetHost, targetPort, authToken };
}

const HEARTBEAT_INTERVAL_MS = 10_000;
const HEARTBEAT_TIMEOUT_MS = 8_000;

async function sendTunnelControlFrame(
  connection: Connection,
  config: ClientConfig,
  isHeartbeat: boolean
): Promise<Record<string, any>> {
  const regStream = await connection.newStream(AEON_TUNNEL_REGISTER_PROTOCOL);
  const payload = Buffer.from(
    JSON.stringify({
      token: config.authToken,
      target: `${config.targetHost}:${config.targetPort}`,
      heartbeat: isHeartbeat
    }) + '\n',
    'utf8'
  );
  const chunk = new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);

  if (typeof (regStream as any).send === 'function') {
    await (regStream as any).send(chunk);
  } else if (typeof (regStream as any).sink === 'function') {
    await (regStream as any).sink((async function* () { yield chunk; })());
  }

  const source = (regStream as any).source || regStream;
  let responseText = '';
  for await (const part of source) {
    const buf = part instanceof Uint8Array ? part : part.subarray();
    responseText += new TextDecoder().decode(buf);
    if (responseText.includes('\n') || responseText.includes('}')) break;
  }

  try {
    (regStream as any).close?.();
  } catch {}

  return JSON.parse(responseText.trim() || '{}');
}

async function registerWithRelay(connection: Connection, config: ClientConfig): Promise<void> {
  const parsed = await sendTunnelControlFrame(connection, config, false);
  if (parsed.status !== 'registered') {
    throw new Error(`Relay rejected tunnel registration: ${parsed.reason || 'unknown'}`);
  }

  logJSON('info', 'validator_tunnel_active', {
    relay_peer: connection.remotePeer.toString(),
    validator_slug: parsed.slug || 'default',
    ingress_port: parsed.ingressPort,
    forwarding_to: `${config.targetHost}:${config.targetPort}`
  });
}

function startTunnelHeartbeat(
  connection: Connection,
  config: ClientConfig,
  isShuttingDown: () => boolean
): ReturnType<typeof setInterval> {
  const timer = setInterval(async () => {
    if (isShuttingDown() || connection.status !== 'open') {
      clearInterval(timer);
      return;
    }

    try {
      const timeout = new Promise<never>((_, reject) => {
        const t = setTimeout(() => reject(new Error('Heartbeat timeout')), HEARTBEAT_TIMEOUT_MS);
        if (typeof t.unref === 'function') t.unref();
      });

      const res = await Promise.race([
        sendTunnelControlFrame(connection, config, true),
        timeout
      ]);

      if (res.status !== 'registered') {
        throw new Error(`Unexpected heartbeat status: ${res.reason || res.status}`);
      }
    } catch (err: any) {
      logJSON('warn', 'validator_heartbeat_failed', { error: err?.message });
      clearInterval(timer);
      try {
        await connection.close();
      } catch {}
    }
  }, HEARTBEAT_INTERVAL_MS);

  if (typeof timer.unref === 'function') timer.unref();
  return timer;
}

async function main(): Promise<void> {
  const config = parseArgs(process.argv.slice(2));
  let shuttingDown = false;
  let activeConnection: Connection | null = null;

  const node = await createLibp2p({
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

  // Handle inbound forwarded RPC/P2P streams multiplexed from the Akash relay
  node.handle(AEON_TUNNEL_FORWARD_PROTOCOL, (arg1: any) => {
    const stream: Stream = arg1?.stream || arg1;
    const streamId = stream.id || `fwd-${Date.now()}`;
    const localSocket = net.createConnection({ host: config.targetHost, port: config.targetPort });

    pipeStreamAndSocket(stream, localSocket, streamId, null, (err) => {
      logJSON('error', 'local_target_error', {
        stream_id: streamId,
        target: `${config.targetHost}:${config.targetPort}`,
        error: err.message
      });
    });
  }, {
    maxInboundStreams: 4096,
    maxOutboundStreams: 4096
  });

  await node.start();
  logJSON('info', 'validator_connector_started', {
    client_peer_id: node.peerId.toString(),
    relay: config.relayMultiaddr,
    target: `${config.targetHost}:${config.targetPort}`
  });

  const connectLoop = async () => {
    let backoffMs = 1000;
    while (!shuttingDown) {
      try {
        const targetAddr = multiaddr(config.relayMultiaddr);
        const conn = await node.dial(targetAddr as any);
        activeConnection = conn;
        backoffMs = 1000;

        await registerWithRelay(conn, config);
        const heartbeatTimer = startTunnelHeartbeat(conn, config, () => shuttingDown);

        // Wait until this connection closes before reconnecting
        try {
          await new Promise<void>((resolve) => {
            const onClose = (evt: any) => {
              if (evt.detail?.id === conn.id) {
                node.removeEventListener('connection:close', onClose);
                resolve();
              }
            };
            node.addEventListener('connection:close', onClose);
          });
        } finally {
          clearInterval(heartbeatTimer);
        }

        activeConnection = null;
        if (!shuttingDown) {
          logJSON('warn', 'relay_connection_lost_reconnecting', { retry_ms: backoffMs });
        }
      } catch (err: any) {
        activeConnection = null;
        if (!shuttingDown) {
          logJSON('error', 'relay_connect_failed', { error: err?.message, retry_ms: backoffMs });
        }
      }

      if (!shuttingDown) {
        await new Promise((r) => setTimeout(r, backoffMs));
        backoffMs = Math.min(backoffMs * 2, 30000);
      }
    }
  };

  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    logJSON('info', 'validator_connector_shutting_down');
    try {
      if (activeConnection) await activeConnection.close();
      await node.stop();
    } catch {}
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await connectLoop();
}

main().catch((err) => {
  logJSON('error', 'validator_connector_fatal', { error: err?.message });
  process.exit(1);
});
