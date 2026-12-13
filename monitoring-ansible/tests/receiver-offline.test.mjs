import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm, rmdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createWebhookServer } from '../../monitoring-lab-native/scripts/alert-webhook.mjs';

const fixtureToken = 'fixture-token-only_'.repeat(3);

async function request(server, { method, url, token, body }) {
    assert.equal(server.listening, false);
    const stream = Readable.from(body ? [Buffer.from(JSON.stringify(body))] : []);
    stream.method = method;
    stream.url = url;
    stream.headers = { 'content-type': 'application/json' };
    if (token) stream.headers.authorization = 'Bearer ' + token;
    let response;
    await server.listeners('request')[0](stream, {
        writeHead(status) { response = { status }; },
        end(value) { response.body = JSON.parse(value); },
    });
    assert.equal(server.listening, false);
    return response;
}

test('receiver imports, rejects anonymous access and persists bounded grouped retries without a socket', async () => {
    const directory = await mkdtemp(fileURLToPath(new URL('../.work/receiver-', import.meta.url)));
    try {
        const now = () => Date.parse('2026-01-01T00:00:00Z');
        const server = createWebhookServer(fixtureToken, directory, now);
        const status = await request(server, { method: 'GET', url: '/healthz' });
        assert.equal(status.status, 401);
        const value = {
            version: '4',
            receiver: 'warning',
            status: 'firing',
            groupKey: 'fixture-group',
            truncatedAlerts: 0,
            alerts: [
                { fingerprint: '0000000000000001', status: 'firing', startsAt: '2026-01-01T00:00:00Z' },
                { fingerprint: '0000000000000002', status: 'firing', startsAt: '2026-01-01T00:00:00Z' },
            ],
        };
        const delivery = { method: 'POST', url: '/alerts/warning', token: fixtureToken, body: value };
        assert.equal((await request(server, delivery)).body.duplicate, false);
        const restarted = createWebhookServer(fixtureToken, directory, now);
        assert.equal((await request(restarted, delivery)).body.duplicate, true);
        const snapshot = await readFile(join(directory, 'notifications.json'), 'utf8');
        assert.equal(JSON.parse(snapshot)[0].alerts.length, 2);
        assert.equal(JSON.parse(snapshot).length, 1);
        assert.equal(snapshot.includes(fixtureToken), false);
        assert.equal(snapshot.includes(value.groupKey), false);
        assert.deepEqual(await readdir(directory), ['notifications.json']);
        const acceptable = JSON.parse(snapshot)[0];
        const seeded = Array.from({ length: 256 }, (_, i) => ({
            ...acceptable,
            key: i.toString(16).padStart(64, '0'),
        }));
        await writeFile(join(directory, 'notifications.json'), JSON.stringify(seeded));
        const bounded = createWebhookServer(fixtureToken, directory, now);
        assert.equal((await request(bounded, delivery)).body.duplicate, false);
        const entries = JSON.parse(await readFile(join(directory, 'notifications.json'), 'utf8'));
        assert.equal(entries.length, 256);
        assert.equal(entries[0].key, seeded[1].key);
        assert.equal(entries[255].key, acceptable.key);
    } finally {
        await rm(join(directory, 'notifications.json'), { force: true });
        await rm(join(directory, 'notifications.json.partial'), { force: true });
        await rmdir(directory);
    }
});
