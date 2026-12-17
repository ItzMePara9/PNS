import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createPnsApp } from '../../server/app.ts';
import { parsePortSpec, detectSystemServiceConflicts, resolveTargetSpan } from '../../server/forwarding.ts';
import { generateTotpCode, generateWireGuardPublicKey } from '../../server/security.ts';

async function startTestServer() {
  const { app, db, attachWebSocket } = createPnsApp(':memory:');
  const server = http.createServer(app);
  attachWebSocket(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return {
    baseUrl,
    db,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

test('Port specification parser handles single, list, range, and mixed expressions', () => {
  assert.deepEqual(parsePortSpec('25565'), [{ start: 25565, end: 25565 }]);
  assert.deepEqual(parsePortSpec('25565, 25566, 8080, 3000'), [
    { start: 3000, end: 3000 },
    { start: 8080, end: 8080 },
    { start: 25565, end: 25565 },
    { start: 25566, end: 25566 },
  ]);
  assert.deepEqual(parsePortSpec('80, 443, 8080, 25565-25575'), [
    { start: 80, end: 80 },
    { start: 443, end: 443 },
    { start: 8080, end: 8080 },
    { start: 25565, end: 25575 },
  ]);
  assert.throws(() => parsePortSpec('25565, 25560-25570'), /Overlapping ports/);
  assert.throws(() => parsePortSpec('70000'), /out of valid range/);
  assert.deepEqual(detectSystemServiceConflicts({ start: 20, end: 25 }, false), [
    { port: 22, service: 'SSH Management' },
  ]);
  assert.deepEqual(resolveTargetSpan({ start: 25000, end: 25010 }, { mode: 'offset', targetPort: 30000 }), {
    start: 30000,
    end: 30010,
  });
});

test('First-time setup claims zero-demo database, locks setup permanently, and enforces CSRF + TOTP 2FA', async () => {
  const srv = await startTestServer();
  try {
    // 1. Fresh install requires setup
    const statusRes = await fetch(`${srv.baseUrl}/api/auth/status`);
    const status = (await statusRes.json()) as { needs_setup: boolean };
    assert.equal(status.needs_setup, true);

    // 2. Preview optional TOTP during setup
    const previewRes = await fetch(`${srv.baseUrl}/api/auth/setup/totp-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'netadmin' }),
    });
    assert.equal(previewRes.status, 200);
    const preview = (await previewRes.json()) as { secret: string; qr_data_url: string };
    assert.ok(preview.secret.length >= 16);
    assert.ok(preview.qr_data_url.startsWith('data:image/png;base64,'));

    // 3. Complete setup with email, controller_url, node_name, and verified TOTP
    const setupRes = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'netadmin',
        email: 'ops@example.net',
        password: 'SuperSecurePassword123!',
        controller_url: 'https://pns.example.net',
        node_name: 'pns-ctrl-eu-01',
        totp_secret: preview.secret,
        totp_code: generateTotpCode(preview.secret),
      }),
    });
    assert.equal(setupRes.status, 201);
    const cookie = setupRes.headers.get('set-cookie')?.split(';')[0] || '';
    const setupBody = (await setupRes.json()) as { csrf_token: string; totp_enabled: boolean };
    assert.ok(cookie.includes('pns_session='));
    assert.equal(setupBody.totp_enabled, true);

    // 4. Setup and TOTP preview endpoints are permanently locked (403)
    const setupAgain = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'attacker',
        email: 'x@example.net',
        password: 'Password123456',
        controller_url: 'https://evil.example.net',
        node_name: 'evil-node',
      }),
    });
    assert.equal(setupAgain.status, 403);

    const previewLocked = await fetch(`${srv.baseUrl}/api/auth/setup/totp-preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'attacker' }),
    });
    assert.equal(previewLocked.status, 403);

    // 5. Fresh DB contains zero relays, clients, public IPs, forwarding rules, or telemetry samples
    const overviewRes = await fetch(`${srv.baseUrl}/api/overview`, { headers: { Cookie: cookie } });
    assert.equal(overviewRes.status, 200);
    const overview = (await overviewRes.json()) as {
      stats: { total_relays: number; total_clients: number; total_rules: number };
      relays: unknown[];
      telemetry: unknown[];
    };
    assert.equal(overview.stats.total_relays, 0);
    assert.equal(overview.stats.total_clients, 0);
    assert.equal(overview.stats.total_rules, 0);
    assert.equal(overview.relays.length, 0);
    assert.equal(overview.telemetry.length, 0);

    // 6. Direct manual relay/client creation endpoints do not exist
    const csrfHeaders = { Cookie: cookie, 'X-CSRF-Token': setupBody.csrf_token, 'Content-Type': 'application/json' };
    const directRelay = await fetch(`${srv.baseUrl}/api/relays`, {
      method: 'POST',
      headers: csrfHeaders,
      body: JSON.stringify({ name: 'fake-relay', primary_ip: '192.0.2.1' }),
    });
    assert.equal(directRelay.status, 404);

    // 7. Mutating cookie request without CSRF header must fail with 403
    const noCsrfRes = await fetch(`${srv.baseUrl}/api/codes`, {
      method: 'POST',
      headers: { Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify({ node_type: 'client', label: 'test' }),
    });
    assert.equal(noCsrfRes.status, 403);

    // 8. Login without TOTP fails with totp_required, login with valid TOTP succeeds
    const loginNoTotp = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'netadmin', password: 'SuperSecurePassword123!' }),
    });
    assert.equal(loginNoTotp.status, 401);
    const loginNoTotpBody = (await loginNoTotp.json()) as { totp_required: boolean };
    assert.equal(loginNoTotpBody.totp_required, true);

    const loginOk = await fetch(`${srv.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'netadmin',
        password: 'SuperSecurePassword123!',
        totp_code: generateTotpCode(preview.secret),
      }),
    });
    assert.equal(loginOk.status, 200);
  } finally {
    await srv.close();
  }
});

test('Real relay/client enrollment, telemetry, rule lifecycle ack, conflict rollback, heartbeat expiry, and backup/restore', async () => {
  const srv = await startTestServer();
  try {
    const setupRes = await fetch(`${srv.baseUrl}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'admin',
        email: 'admin@example.net',
        password: 'SuperSecurePassword123!',
        controller_url: srv.baseUrl,
        node_name: 'pns-ctrl-01',
      }),
    });
    const cookie = setupRes.headers.get('set-cookie')?.split(';')[0] || '';
    const { csrf_token: csrf } = (await setupRes.json()) as { csrf_token: string };
    const headers = { Cookie: cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' };

    // 1. Issue relay enrollment code and enroll real relay
    const rCodeRes = await fetch(`${srv.baseUrl}/api/codes`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ node_type: 'relay', label: 'edge-fra-01', ttl_minutes: 30 }),
    });
    assert.equal(rCodeRes.status, 201);
    const { code: relayCode } = (await rCodeRes.json()) as { code: string };
    assert.ok(relayCode.startsWith('PNS-R-'));

    const enrollRelayRes = await fetch(`${srv.baseUrl}/api/v1/enroll/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: relayCode,
        name: 'edge-fra-01',
        location: 'Frankfurt DE',
        primary_ip: '198.51.100.14',
        wg_public_key: generateWireGuardPublicKey(),
        wg_port: 51820,
      }),
    });
    assert.equal(enrollRelayRes.status, 201);
    const enrolledRelay = (await enrollRelayRes.json()) as {
      relay_id: string;
      machine_token: string;
      tunnel_subnet: string;
    };
    assert.ok(enrolledRelay.machine_token.startsWith('pns_tok_'));
    assert.equal(enrolledRelay.tunnel_subnet, '10.200.0.0/24');

    // Replay of relay code must fail
    const relayReplay = await fetch(`${srv.baseUrl}/api/v1/enroll/relay`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: relayCode,
        name: 'replay-relay',
        primary_ip: '198.51.100.99',
        wg_public_key: generateWireGuardPublicKey(),
      }),
    });
    assert.equal(relayReplay.status, 401);

    // Inspect public IPs to obtain the enrolled primary IP ID
    const ipsRes = await fetch(`${srv.baseUrl}/api/public-ips`, { headers: { Cookie: cookie } });
    const { public_ips } = (await ipsRes.json()) as { public_ips: Array<{ id: string; relay_id: string }> };
    assert.equal(public_ips.length, 1);
    const primaryIpId = public_ips[0].id;

    // 2. Issue client enrollment code and enroll real client
    const cCodeRes = await fetch(`${srv.baseUrl}/api/codes`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ node_type: 'client', relay_id: enrolledRelay.relay_id, label: 'app-node-01', ttl_minutes: 30 }),
    });
    assert.equal(cCodeRes.status, 201);
    const { code: clientCode } = (await cCodeRes.json()) as { code: string };
    assert.ok(clientCode.startsWith('PNS-C-'));

    const enrollClientRes = await fetch(`${srv.baseUrl}/api/v1/enroll/client`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: clientCode,
        hostname: 'app-node-01',
        os_info: 'Ubuntu 24.04',
        arch: 'amd64',
        wg_public_key: generateWireGuardPublicKey(),
      }),
    });
    assert.equal(enrollClientRes.status, 201);
    const enrolledClient = (await enrollClientRes.json()) as {
      client_id: string;
      tunnel_ip: string;
      machine_token: string;
    };
    assert.equal(enrolledClient.tunnel_ip, '10.200.0.2');

    // Replay of client code must fail
    const clientReplay = await fetch(`${srv.baseUrl}/api/v1/enroll/client`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code: clientCode,
        hostname: 'ci-replay',
        wg_public_key: generateWireGuardPublicKey(),
      }),
    });
    assert.equal(clientReplay.status, 401);

    // 3. Report real telemetry heartbeats
    const relayHbRes = await fetch(`${srv.baseUrl}/api/v1/relay/heartbeat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${enrolledRelay.machine_token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cpu_percent: 18.4,
        memory_percent: 41.2,
        disk_percent: 29.5,
        uptime_sec: 86400,
        bandwidth_rx_mbps: 12.5,
        bandwidth_tx_mbps: 8.2,
        total_bytes_rx: 5000000,
        total_bytes_tx: 3200000,
      }),
    });
    assert.equal(relayHbRes.status, 200);

    const agentHbRes = await fetch(`${srv.baseUrl}/api/v1/agent/heartbeat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${enrolledClient.machine_token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        cpu_percent: 9.1,
        memory_percent: 22.0,
        disk_percent: 14.0,
        uptime_sec: 43200,
        latency_ms: 14.3,
        bandwidth_rx_mbps: 6.1,
        bandwidth_tx_mbps: 4.4,
      }),
    });
    assert.equal(agentHbRes.status, 200);

    // 4. Create forwarding rules -> start in 'pending' state
    const rule1Res = await fetch(`${srv.baseUrl}/api/rules`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Minecraft Java',
        relay_id: enrolledRelay.relay_id,
        public_ip_id: primaryIpId,
        client_id: enrolledClient.client_id,
        protocol: 'tcp',
        port_spec: '25565',
        target_mapping: { mode: 'preserve' },
      }),
    });
    assert.equal(rule1Res.status, 201);
    const rule1Body = (await rule1Res.json()) as { rules: Array<{ id: string; status: string }> };
    assert.equal(rule1Body.rules[0].status, 'pending');
    const rule1Id = rule1Body.rules[0].id;

    // Conflict with existing rule on port 25565
    const conflictRes = await fetch(`${srv.baseUrl}/api/rules`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Conflict Rule',
        relay_id: enrolledRelay.relay_id,
        public_ip_id: primaryIpId,
        client_id: enrolledClient.client_id,
        protocol: 'tcp',
        port_spec: '25565',
        target_mapping: { mode: 'preserve' },
      }),
    });
    assert.equal(conflictRes.status, 409);

    // Bulk transactional rollback: first item valid (29100), second item conflicts (25565)
    const bulkFail = await fetch(`${srv.baseUrl}/api/rules/bulk`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        items: [
          {
            name: 'Rollback Probe 29100',
            relay_id: enrolledRelay.relay_id,
            public_ip_id: primaryIpId,
            client_id: enrolledClient.client_id,
            protocol: 'tcp',
            port_spec: '29100',
            target_mapping: { mode: 'preserve' },
          },
          {
            name: 'Conflicting 25565',
            relay_id: enrolledRelay.relay_id,
            public_ip_id: primaryIpId,
            client_id: enrolledClient.client_id,
            protocol: 'tcp',
            port_spec: '25565',
            target_mapping: { mode: 'preserve' },
          },
        ],
      }),
    });
    assert.equal(bulkFail.status, 409);

    // Create second valid rule (25566)
    const rule2Res = await fetch(`${srv.baseUrl}/api/rules`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Bad Apply Probe',
        relay_id: enrolledRelay.relay_id,
        public_ip_id: primaryIpId,
        client_id: enrolledClient.client_id,
        protocol: 'udp',
        port_spec: '25566',
        target_mapping: { mode: 'preserve' },
      }),
    });
    assert.equal(rule2Res.status, 201);
    const rule2Id = ((await rule2Res.json()) as { rules: Array<{ id: string }> }).rules[0].id;

    // 5. Relay sync transitions pending -> applying
    const syncRes = await fetch(`${srv.baseUrl}/api/v1/relay/sync`, {
      headers: { Authorization: `Bearer ${enrolledRelay.machine_token}` },
    });
    assert.equal(syncRes.status, 200);

    const applyingList = (await (await fetch(`${srv.baseUrl}/api/rules`, { headers: { Cookie: cookie } })).json()) as {
      rules: Array<{ id: string; status: string }>;
    };
    assert.equal(applyingList.rules.find((r) => r.id === rule1Id)?.status, 'applying');
    assert.equal(applyingList.rules.find((r) => r.id === rule2Id)?.status, 'applying');

    // 6. Relay ack moves applied rule to 'active' and failed rule to 'failed' with last_error
    const ackRes = await fetch(`${srv.baseUrl}/api/v1/relay/rules/ack`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${enrolledRelay.machine_token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        applied_ids: [rule1Id],
        failed: [{ id: rule2Id, error: 'nft: port already bound by host service' }],
        counters: { [rule1Id]: { bytes: 102400, connections: 7 } },
      }),
    });
    assert.equal(ackRes.status, 200);

    const afterAck = (await (await fetch(`${srv.baseUrl}/api/rules`, { headers: { Cookie: cookie } })).json()) as {
      rules: Array<{ id: string; name: string; status: string; last_error: string; bytes_forwarded: number; active_connections: number }>;
    };
    const r1 = afterAck.rules.find((r) => r.id === rule1Id)!;
    const r2 = afterAck.rules.find((r) => r.id === rule2Id)!;
    assert.equal(r1.status, 'active');
    assert.equal(r1.bytes_forwarded, 102400);
    assert.equal(r1.active_connections, 7);
    assert.equal(r2.status, 'failed');
    assert.match(r2.last_error, /already bound/);
    assert.equal(
      afterAck.rules.some((r) => r.name.includes('Rollback Probe 29100')),
      false
    );

    // 7. Heartbeat timeout automatically marks stale relay offline & client disconnected
    const oldTs = new Date(Date.now() - 180_000).toISOString();
    srv.db.db.prepare('UPDATE relays SET last_heartbeat = ? WHERE id = ?').run(oldTs, enrolledRelay.relay_id);
    srv.db.db.prepare('UPDATE clients SET last_heartbeat = ? WHERE id = ?').run(oldTs, enrolledClient.client_id);

    const expiredOverview = (await (await fetch(`${srv.baseUrl}/api/overview`, { headers: { Cookie: cookie } })).json()) as {
      stats: { online_relays: number; connected_clients: number };
      relays: Array<{ status: string }>;
      telemetry: Array<{ rxMbps: number }>;
    };
    assert.equal(expiredOverview.stats.online_relays, 0);
    assert.equal(expiredOverview.stats.connected_clients, 0);
    assert.equal(expiredOverview.relays[0].status, 'offline');
    assert.ok(expiredOverview.telemetry.length >= 1);

    // 8. Backup export & restore
    const backupRes = await fetch(`${srv.baseUrl}/api/backup`, { headers: { Cookie: cookie } });
    assert.equal(backupRes.status, 200);
    const snapshot = (await backupRes.json()) as Record<string, unknown>;
    const restoreRes = await fetch(`${srv.baseUrl}/api/restore`, {
      method: 'POST',
      headers,
      body: JSON.stringify(snapshot),
    });
    assert.equal(restoreRes.status, 200);
  } finally {
    await srv.close();
  }
});
