import { createHash, timingSafeEqual } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, readSync, renameSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const bodyLimit = 64 * 1024;
const eventLimit = 256;
const storeLimit = 1024 * 1024;
const retryWindow = 30_000;
const routes = new Set(['critical', 'warning', 'unclassified']);
const states = new Set(['firing', 'resolved']);
const digest = value => createHash('sha256').update(value).digest('hex');
const validTime = value => typeof value === 'string' && value.length <= 40 && Number.isFinite(Date.parse(value));

function notification(payload, route) {
    if (payload?.version !== '4' || payload.receiver !== route || !states.has(payload.status) ||
        typeof payload.groupKey !== 'string' || !payload.groupKey || payload.groupKey.length > 1024 ||
        !Array.isArray(payload.alerts) || payload.alerts.length < 1 || payload.alerts.length > 32 ||
        !Number.isSafeInteger(payload.truncatedAlerts) || payload.truncatedAlerts < 0) {
        return null;
    }

    const alerts = [];
    for (const alert of payload.alerts) {
        if (!alert || typeof alert.fingerprint !== 'string' || !/^[0-9a-f]{16}$/.test(alert.fingerprint) ||
            !states.has(alert.status) || !validTime(alert.startsAt)) {
            return null;
        }
        alerts.push({ fingerprint: alert.fingerprint, status: alert.status, start: alert.startsAt });
    }
    alerts.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    return {
        route, group: digest(payload.groupKey), status: payload.status, alerts, truncated: payload.truncatedAlerts,
    };
}

function openEventStore(directory) {
    const path = join(directory, 'notifications.json');
    let events = [];
    if (existsSync(path)) {
        const handle = openSync(path, 'r');
        try {
            const buffer = Buffer.alloc(storeLimit + 1);
            const length = readSync(handle, buffer);
            if (length >= buffer.length) throw new Error('Stored evidence exceeds the limit');
            events = JSON.parse(buffer.toString('utf8', 0, length));
        } finally {
            closeSync(handle);
        }
        if (!Array.isArray(events) || events.length > eventLimit ||
            events.some(entry => !Number.isFinite(entry.receivedMs) || !/^[0-9a-f]{64}$/.test(entry.key))) {
            throw new Error('Stored evidence has an invalid format');
        }
    }
    let duplicates = 0;
    return {
        summary() {
            return { status: 'ok', retained: events.length, duplicates, lastReceived: events.at(-1)?.received ?? null };
        },
        record(event, now) {
            const key = digest(JSON.stringify(event));
            if (events.some(entry => entry.key === key && now >= entry.receivedMs && now - entry.receivedMs < retryWindow)) {
                duplicates++;
                return true;
            }
            const next = events.slice(-(eventLimit - 1));
            next.push({ received: new Date(now).toISOString(), receivedMs: now, key, ...event });
            const encoded = JSON.stringify(next);
            if (Buffer.byteLength(encoded) > storeLimit) throw new Error('Notification evidence exceeded its limit');
            const temporary = `${path}.partial`;
            const handle = openSync(temporary, 'w', 0o600);
            try {
                writeFileSync(handle, encoded);
                fsyncSync(handle);
            } finally {
                closeSync(handle);
            }
            renameSync(temporary, path);
            events = next;
            return false;
        },
    };
}

export function createWebhookServer(secret, directory, now = Date.now) {
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(secret)) throw new Error('Webhook secret has an invalid format');
    const expected = Buffer.from(digest(`Bearer ${secret}`), 'hex');
    const store = openEventStore(directory);
    const server = createServer({ headersTimeout: 5000, requestTimeout: 6000, connectionsCheckingInterval: 1000,
        keepAliveTimeout: 1000, maxHeaderSize: 4096 }, async (request, response) => {
        function reply(status, body, close = false) {
            if (response.destroyed || response.writableEnded) return;
            response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
                ...(close ? { Connection: 'close' } : {}) });
            response.end(JSON.stringify(body));
        }
        const supplied = Buffer.from(digest(request.headers.authorization ?? ''), 'hex');
        if (!timingSafeEqual(expected, supplied)) return reply(401, { error: 'unauthorized' }, true);
        if (request.method === 'GET' && request.url === '/healthz') return reply(200, store.summary());
        const route = request.url?.match(/^\/alerts\/([a-z]+)$/)?.[1];
        if (request.method !== 'POST' || !routes.has(route)) return reply(404, { error: 'not found' }, true);
        if (!/^application\/json(?:\s*;|$)/i.test(request.headers['content-type'] ?? '')) {
            return reply(415, { error: 'expected JSON' }, true);
        }
        if (Number(request.headers['content-length']) > bodyLimit) return reply(413, { error: 'body too large' }, true);

        const chunks = [];
        let received = 0;
        const deadline = setTimeout(() => reply(408, { error: 'request timeout' }, true), 4000);
        try {
            for await (const chunk of request.iterator({ destroyOnReturn: false })) {
                if (response.writableEnded) return;
                received += chunk.length;
                if (received > bodyLimit) return reply(413, { error: 'body too large' }, true);
                chunks.push(chunk);
            }
            if (response.writableEnded) return;
            let payload;
            try {
                payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            } catch {
                return reply(400, { error: 'invalid JSON' });
            }
            const event = notification(payload, route);
            if (!event) return reply(400, { error: 'invalid notification' });
            const duplicate = store.record(event, now());
            reply(200, { status: 'accepted', duplicate });
        } catch {
            reply(503, { error: 'notification unavailable' }, true);
        } finally {
            clearTimeout(deadline);
        }
    });
    server.maxConnections = 16;
    return server;
}

if (process.argv[1] && fileURLToPath(import.meta.url).toLowerCase() === process.argv[1].toLowerCase()) {
    try {
        const [secretPath, directory] = process.argv.slice(2);
        const secret = readFileSync(secretPath, 'utf8').replace(/\r?\n$/, '');
        const server = createWebhookServer(secret, directory);
        server.on('error', () => { process.exitCode = 1; console.error('Webhook listener unavailable.'); });
        server.listen(19094, '127.0.0.1');
        process.on('SIGINT', () => server.close());
        process.on('SIGTERM', () => server.close());
    } catch {
        process.exitCode = 1;
        console.error('Webhook initialization failed.');
    }
}
