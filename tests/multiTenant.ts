import http from 'node:http';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

/**
 * Multi-Tenant Reverse-Tunnel Smoke Test
 * Verifies two concurrent validators (val-a on 26657, val-b on 26658)
 * registered with distinct tokens under VALIDATOR_TOKENS, ensuring
 * /v/val-a/... and /v/val-b/... and X-Aeon-Validator route with zero leakage.
 */

function startMockValidator(port: number, name: string): Promise<http.Server> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ validator: name, port, path: req.url }));
    });
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

function httpGet(port: number, path: string, headers: Record<string, string> = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method: 'GET', headers }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode || 0, body }));
    });
    req.on('error', reject);
    req.setTimeout(5000, () => req.destroy(new Error('HTTP timeout')));
    req.end();
  });
}

async function run() {
  const originA = await startMockValidator(26657, 'val-a');
  const originB = await startMockValidator(26658, 'val-b');

  const INGRESS_PORT = 18082;
  const P2P_PORT = 19092;
  const CONTROL_PORT = 19093;

  const relay = spawn(process.execPath, ['dist/src/relay.js'], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      INGRESS_PORT: String(INGRESS_PORT),
      RELAY_P2P_PORT: String(P2P_PORT),
      RELAY_CONTROL_PORT: String(CONTROL_PORT),
      VALIDATOR_TOKENS: 'val-a:token-alpha,val-b:token-beta'
    }
  });

  const clients: ReturnType<typeof spawn>[] = [];
  const cleanup = () => {
    for (const c of clients) { try { c.kill(); } catch {} }
    try { relay.kill(); } catch {}
    try { originA.close(); } catch {}
    try { originB.close(); } catch {}
  };

  try {
    let relayOutLog = '';
    let relayBuf = '';
    relay.stderr.on('data', (d) => process.stderr.write(`[relay stderr] ${d}`));
    const relayMa = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        console.error('[relay stdout dump]\n' + relayOutLog);
        reject(new Error('Relay startup timeout'));
      }, 35000);
      relay.stdout.on('data', (d) => {
        const text = d.toString();
        relayOutLog += text;
        relayBuf += text;
        const lines = relayBuf.split('\n');
        relayBuf = lines.pop() || '';
        for (const line of lines) {
          if (!line.trim()) continue;
          try {
            const msg = JSON.parse(line);
            if (msg.event === 'relay_node_online') {
              clearTimeout(timer);
              const ma = msg.listen_addresses.find((a: string) => a.includes('127.0.0.1')) || msg.listen_addresses[0];
              resolve(ma);
            }
          } catch {}
        }
      });
    });

    const connectValidator = (targetPort: number, token: string, expectedSlug: string) =>
      new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Validator ${expectedSlug} registration timeout`)), 35000);
        const child = spawn(process.execPath, [
          'dist/src/client.js',
          '--relay', relayMa,
          '--target', `127.0.0.1:${targetPort}`,
          '--token', token
        ], { stdio: ['ignore', 'pipe', 'pipe'] });
        clients.push(child);
        let childBuf = '';
        child.stdout.on('data', (d) => {
          childBuf += d.toString();
          const lines = childBuf.split('\n');
          childBuf = lines.pop() || '';
          for (const line of lines) {
            if (!line.trim()) continue;
            try {
              const msg = JSON.parse(line);
              if (msg.event === 'validator_tunnel_active') {
                assert.equal(msg.validator_slug, expectedSlug);
                clearTimeout(timer);
                resolve();
              }
            } catch {}
          }
        });
      });

    await Promise.all([
      connectValidator(26657, 'token-alpha', 'val-a'),
      connectValidator(26658, 'token-beta', 'val-b')
    ]);

    // 1. Path-prefix routing to val-a (path stripped to /status)
    const resA = await httpGet(INGRESS_PORT, '/v/val-a/status');
    assert.equal(resA.status, 200);
    const jsonA = JSON.parse(resA.body);
    assert.equal(jsonA.validator, 'val-a');
    assert.equal(jsonA.port, 26657);
    assert.equal(jsonA.path, '/status');

    // 2. Path-prefix routing to val-b (path stripped to /health)
    const resB = await httpGet(INGRESS_PORT, '/v/val-b/health');
    assert.equal(resB.status, 200);
    const jsonB = JSON.parse(resB.body);
    assert.equal(jsonB.validator, 'val-b');
    assert.equal(jsonB.port, 26658);
    assert.equal(jsonB.path, '/health');

    // 3. Header routing via X-Aeon-Validator
    const resHeader = await httpGet(INGRESS_PORT, '/block?height=10', { 'X-Aeon-Validator': 'val-a' });
    assert.equal(resHeader.status, 200);
    const jsonH = JSON.parse(resHeader.body);
    assert.equal(jsonH.validator, 'val-a');
    assert.equal(jsonH.path, '/block?height=10');

    // 4. Unknown validator slug -> 404 AeonAegis_UnknownValidator
    const res404 = await httpGet(INGRESS_PORT, '/v/nonexistent/status');
    assert.equal(res404.status, 404);
    assert.equal(res404.body.trim(), 'AeonAegis_UnknownValidator');

    console.log('✅ MULTI-TENANT TEST PASSED: val-a (26657) & val-b (26658) isolated with zero cross-tenant leakage.');
  } finally {
    cleanup();
  }
}

run().catch((err) => {
  console.error('❌ MULTI-TENANT TEST FAILED:', err);
  process.exit(1);
});
