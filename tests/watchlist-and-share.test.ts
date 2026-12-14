import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import {
  forgetAuditShare,
  getAuditSharesSnapshot,
  parseAuditShareRevocation,
  rememberAuditShare,
  subscribeAuditShares,
} from '../src/lib/store/audit-shares';
import { kvDel } from '../src/lib/server/kv';
import { saveWatchlist } from '../src/lib/server/watchlist';
import { useWatchlistStore } from '../src/lib/watchlist/store';
import { emptyWatchlistState, type WatchlistState } from '../src/lib/watchlist/types';

function stubBrowserStorage(context: TestContext) {
  const entries: Record<string, string> = Object.create(null);
  const storage = Object.defineProperties(entries, {
    getItem: { value: (key: string) => entries[key] ?? null },
    setItem: { value: (key: string, value: string) => { entries[key] = value; } },
    removeItem: { value: (key: string) => { delete entries[key]; } },
  });
  for (const [key, value] of [['window', new EventTarget()], ['localStorage', storage]] as const) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    context.after(() => {
      if (original) Object.defineProperty(globalThis, key, original);
      else Reflect.deleteProperty(globalThis, key);
    });
  }
  return entries;
}

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
}

test('clearing a watchlist follows pending edits and ignores a stale read', async (context) => {
  stubBrowserStorage(context);
  useWatchlistStore.setState(useWatchlistStore.getInitialState(), true);
  let server = emptyWatchlistState();
  const writeStarted = deferred();
  const finishWrite = deferred();
  const readStarted = deferred();
  const finishRead = deferred();
  const writtenCounts: number[] = [];
  let holdRead = false;
  context.mock.method(globalThis, 'fetch', async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method === 'POST') {
      server = (JSON.parse(String(init.body)) as { state: WatchlistState }).state;
      writtenCounts.push(server.targets.length);
      if (server.targets.length > 0) {
        writeStarted.release();
        await finishWrite.promise;
      }
      return Response.json({ success: true, updatedAt: server.updatedAt });
    }
    const snapshot = server;
    if (holdRead) {
      holdRead = false;
      readStarted.release();
      await finishRead.promise;
    }
    return Response.json({ state: snapshot });
  });

  await useWatchlistStore.getState().load();
  assert.ok(useWatchlistStore.getState().addTarget({ url: 'watchlist-test.invalid' }));
  await writeStarted.promise;
  holdRead = true;
  const staleRead = useWatchlistStore.getState().load();
  await readStarted.promise;
  const clearing = useWatchlistStore.getState().clearAll();
  await Promise.resolve();
  const writesWhilePending = [...writtenCounts];
  finishWrite.release();
  const cleared = await clearing;
  finishRead.release();
  await staleRead;

  assert.deepEqual(writesWhilePending, [1]);
  assert.equal(cleared, true);
  assert.deepEqual(writtenCounts, [1, 0]);
  assert.deepEqual(useWatchlistStore.getState().state.targets, []);
  useWatchlistStore.setState(useWatchlistStore.getInitialState(), true);
  await useWatchlistStore.getState().load();
  assert.deepEqual(useWatchlistStore.getState().state.targets, []);
});

test('failed watchlist clear keeps the local list available for retry', async (context) => {
  stubBrowserStorage(context);
  useWatchlistStore.setState(useWatchlistStore.getInitialState(), true);
  let rejectClear = true;
  context.mock.method(globalThis, 'fetch', async (_url: RequestInfo | URL, init?: RequestInit) => {
    if (init?.method !== 'POST') return Response.json({ state: emptyWatchlistState() });
    const { state } = JSON.parse(String(init.body)) as { state: WatchlistState };
    if (state.targets.length === 0 && rejectClear) {
      return Response.json({ message: 'Sync unavailable.' }, { status: 503 });
    }
    return Response.json({ success: true, updatedAt: state.updatedAt });
  });

  await useWatchlistStore.getState().load();
  assert.ok(useWatchlistStore.getState().addTarget({ url: 'watchlist-retry.invalid' }));
  assert.equal(await useWatchlistStore.getState().clearAll(), false);
  assert.equal(useWatchlistStore.getState().state.targets.length, 1);
  assert.equal(useWatchlistStore.getState().syncError, 'Sync unavailable.');
  rejectClear = false;
  assert.equal(await useWatchlistStore.getState().clearAll(), true);
  assert.equal(useWatchlistStore.getState().state.targets.length, 0);
});

test('audit share storage restores only revocation details after a fresh read', (context) => {
  const storage = stubBrowserStorage(context);
  const unsubscribe = subscribeAuditShares(() => {});
  const share = parseAuditShareRevocation({
    id: 'x'.repeat(16),
    deleteToken: 'y'.repeat(43),
    expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    link: 'https://example.invalid/share/x#key=recipient-key',
    report: 'confidential report',
  });
  assert.ok(share);
  assert.equal(rememberAuditShare(share), true);
  unsubscribe();

  const persisted = Object.values(storage);
  assert.equal(persisted.length, 1);
  assert.deepEqual(JSON.parse(persisted[0]), share);
  assert.deepEqual(Object.keys(share).sort(), ['deleteToken', 'expiresAt', 'id']);
  assert.deepEqual(getAuditSharesSnapshot(), [share]);
  forgetAuditShare(share.id);
  assert.deepEqual(getAuditSharesSnapshot(), []);
  assert.deepEqual(Object.keys(storage), []);
});

test('remote storage failure is reported when clearing or revoking persisted records', async (context) => {
  for (const [key, value] of [
    ['UPSTASH_REDIS_REST_URL', 'http://127.0.0.1:8765'],
    ['UPSTASH_REDIS_REST_TOKEN', 'local-fixture'],
  ]) {
    const prior = process.env[key];
    process.env[key] = value;
    context.after(() => {
      if (prior === undefined) delete process.env[key];
      else process.env[key] = prior;
    });
  }
  context.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 503 }));
  await assert.rejects(saveWatchlist('x'.repeat(43), emptyWatchlistState()), /HTTP 503/);
  await assert.rejects(kvDel('cyberkit:share:test-revocation'), /HTTP 503/);
});
