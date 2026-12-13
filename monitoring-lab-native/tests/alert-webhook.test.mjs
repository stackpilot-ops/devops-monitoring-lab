import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createWebhookServer } from '../scripts/alert-webhook.mjs';

const fixtureSecret = 'a'.repeat(48);
const authorization = `Bearer ${fixtureSecret}`;

function payload(fingerprint, route = 'warning', status = 'firing') {
    return {
        version: '4', receiver: route, status, groupKey: '{}:fixture', truncatedAlerts: 0,
        alerts: [{ fingerprint: fingerprint.toString(16).padStart(16, '0'), status, startsAt: '2026-01-01T00:00:00Z' }],
    };
}

async function fixture(t) {
    const directory = mkdtempSync(join(tmpdir(), 'native-webhook-test-'));
    let now = Date.parse('2026-01-01T00:00:00Z');
    let server;
    let url;
    async function start() {
        server = createWebhookServer(fixtureSecret, directory, () => now);
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        url = `http://127.0.0.1:${server.address().port}`;
    }
    async function stop() {
        if (server?.listening) await new Promise(resolve => server.close(resolve));
    }
    await start();
    t.after(async () => {
        await stop();
        for (const item of readdirSync(directory)) unlinkSync(join(directory, item));
        rmdirSync(directory);
    });
    return {
        url: () => url, advance: ms => { now += ms; },
        restart: async () => { await stop(); await start(); },
        stored: () => JSON.parse(readFileSync(join(directory, 'notifications.json'), 'utf8')),
        send: (event, auth = authorization, path = '/alerts/warning') => fetch(url + path, {
            method: 'POST', headers: { authorization: auth, 'Content-Type': 'application/json' },
            body: typeof event === 'string' ? event : JSON.stringify(event),
        }),
    };
}

test('requires authentication and validates routes, body size, media type, and schema', async t => {
    const app = await fixture(t);
    assert.equal((await fetch(app.url() + '/healthz')).status, 401);
    assert.equal((await app.send(payload(1), 'Bearer invalid')).status, 401);
    assert.equal((await app.send(payload(1), authorization, '/invalid')).status, 404);
    assert.equal((await app.send(payload(1, 'critical'))).status, 400);
    assert.equal((await app.send('{')).status, 400);
    assert.equal((await app.send(' '.repeat(65537))).status, 413);
    const wrongType = await fetch(app.url() + '/alerts/warning', {
        method: 'POST', body: 'text', headers: { authorization },
    });
    assert.equal(wrongType.status, 415);
    const chunked = await new Promise((resolve, reject) => {
        const client = request(app.url() + '/alerts/warning', {
            method: 'POST', headers: { authorization, 'Content-Type': 'application/json' },
        }, response => {
            response.resume();
            resolve(response.statusCode);
        });
        client.on('error', reject);
        client.write(' '.repeat(33000));
        client.end(' '.repeat(33000));
    });
    assert.equal(chunked, 413);
    for (const route of ['warning', 'critical', 'unclassified']) {
        const response = await app.send(payload(1, route), authorization, '/alerts/' + route);
        assert.deepEqual(await response.json(), { status: 'accepted', duplicate: false });
    }
});

test('deduplicates retries across restart, handles resolution, and accepts a later repeat', async t => {
    const app = await fixture(t);
    const event = payload(2);
    event.alerts.push(payload(3).alerts[0]);
    assert.equal((await (await app.send(event)).json()).duplicate, false);
    await app.restart();
    event.alerts.reverse();
    assert.equal((await (await app.send(event)).json()).duplicate, true);
    assert.equal(app.stored().length, 1);
    assert.equal(app.stored()[0].alerts.length, 2);
    assert.equal((await (await app.send(payload(2, 'warning', 'resolved'))).json()).duplicate, false);
    app.advance(31_000);
    assert.equal((await (await app.send(event)).json()).duplicate, false);
    assert.equal(app.stored().length, 3);
    const health = await fetch(app.url() + '/healthz', { headers: { authorization } });
    assert.equal((await health.json()).duplicates, 1);
});

test('caps retained events and persists the cap across restart', async t => {
    const app = await fixture(t);
    for (let fingerprint = 0; fingerprint < 259; fingerprint++) {
        const response = await app.send(payload(fingerprint));
        assert.equal(response.status, 200);
        await response.json();
    }
    const stored = app.stored();
    assert.equal(stored.length, 256);
    assert.equal(stored[0].alerts[0].fingerprint, '0000000000000003');
    await app.restart();
    const health = await fetch(app.url() + '/healthz', { headers: { authorization } });
    assert.equal((await health.json()).retained, 256);
});
