#!/usr/bin/env node
/**
 * Local, file-backed stand-in for the Upstash Redis REST API.
 *
 * CyberKit only needs a small slice of Redis over Upstash's REST transport:
 * GET, SET (EX/PX/NX/XX/GET/KEEPTTL), INCR, PEXPIRE, PTTL, and one
 * compare-and-swap EVAL script used by Cloud Sync. This server implements those
 * commands so Cloud Sync and Redis-backed rate limiting can be exercised
 * without an Upstash account.
 *
 * It is a development tool, not a Redis server. It binds to loopback, checks a
 * static bearer token, keeps a single JSON file, and supports no data types
 * beyond strings. The EVAL support is intentionally limited to the script
 * CyberKit ships.
 */
import { createServer } from 'node:http';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 8079;
const DEFAULT_TOKEN = 'cyberkit-local-dev';
const DEFAULT_DATA_FILE = '.upstash-stub/store.json';
const MAX_BODY_BYTES = 32 * 1024 * 1024;

function messageFrom(error) {
  return error instanceof Error ? error.message : String(error);
}

function wrongArgs(name) {
  return new Error(`ERR wrong number of arguments for '${name.toLowerCase()}' command`);
}

function positiveInteger(raw, label) {
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`ERR invalid ${label} value`);
  }
  return value;
}

function globToRegExp(pattern) {
  let source = '^';
  for (const character of pattern) {
    if (character === '*') source += '.*';
    else if (character === '?') source += '.';
    else source += character.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`${source}$`);
}

class StubStore {
  constructor(file) {
    this.file = resolve(file);
    this.entries = new Map();
    this.pendingWrite = null;
    this.load();
  }

  load() {
    if (!existsSync(this.file)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.file, 'utf8'));
      const now = Date.now();
      for (const [key, entry] of Object.entries(parsed.entries ?? {})) {
        if (!entry || typeof entry.value !== 'string') continue;
        const expiresAt = typeof entry.expiresAt === 'number' ? entry.expiresAt : null;
        if (expiresAt !== null && expiresAt <= now) continue;
        this.entries.set(key, { value: entry.value, expiresAt });
      }
    } catch (error) {
      console.warn(`[upstash-stub] ignoring unreadable store at ${this.file}: ${messageFrom(error)}`);
    }
  }

  read(key) {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      this.touch();
      return null;
    }
    return entry.value;
  }

  expiresAt(key) {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      this.touch();
      return null;
    }
    return entry.expiresAt;
  }

  write(key, value, expiresAt = null) {
    this.entries.set(key, { value: String(value), expiresAt });
    this.touch();
  }

  remove(key) {
    if (!this.entries.delete(key)) return 0;
    this.touch();
    return 1;
  }

  keys(pattern = '*') {
    this.purgeExpired();
    const matcher = globToRegExp(pattern);
    return [...this.entries.keys()].filter((key) => matcher.test(key));
  }

  purgeExpired(now = Date.now()) {
    let changed = false;
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt !== null && entry.expiresAt <= now) {
        this.entries.delete(key);
        changed = true;
      }
    }
    if (changed) this.touch();
  }

  touch() {
    if (this.pendingWrite) return;
    this.pendingWrite = setTimeout(() => {
      this.pendingWrite = null;
      this.flush();
    }, 25);
  }

  flush() {
    if (this.pendingWrite) {
      clearTimeout(this.pendingWrite);
      this.pendingWrite = null;
    }
    mkdirSync(dirname(this.file), { recursive: true });
    const payload = JSON.stringify({
      version: 1,
      entries: Object.fromEntries(this.entries),
    });
    const temporary = `${this.file}.tmp`;
    writeFileSync(temporary, payload);
    renameSync(temporary, this.file);
  }

  byteLength() {
    return this.entries.size;
  }
}

function commandSet(store, args) {
  if (args.length < 2) throw wrongArgs('set');
  const [key, value, ...options] = args;
  let onlyIfMissing = false;
  let onlyIfExists = false;
  let returnPrevious = false;
  let ttlMs = null;
  let keepTtl = false;

  for (let index = 0; index < options.length; index += 1) {
    const option = options[index].toUpperCase();
    if (option === 'NX') onlyIfMissing = true;
    else if (option === 'XX') onlyIfExists = true;
    else if (option === 'GET') returnPrevious = true;
    else if (option === 'KEEPTTL') keepTtl = true;
    else if (option === 'EX' || option === 'PX') {
      const raw = options[index + 1];
      if (raw === undefined) throw new Error('ERR syntax error');
      const amount = positiveInteger(raw, option === 'EX' ? 'expire time' : 'expire time');
      ttlMs = option === 'EX' ? amount * 1000 : amount;
      index += 1;
    } else {
      throw new Error('ERR syntax error');
    }
  }

  const previous = store.read(key);
  if (returnPrevious && previous === null) return null;
  if (onlyIfMissing && previous !== null) return returnPrevious ? previous : null;
  if (onlyIfExists && previous === null) return null;

  let expiresAt = null;
  if (ttlMs !== null) expiresAt = Date.now() + ttlMs;
  else if (keepTtl) expiresAt = store.expiresAt(key);

  store.write(key, value, expiresAt);
  return returnPrevious ? previous : 'OK';
}

function commandIncr(store, key, delta) {
  const current = store.read(key);
  if (current !== null && !/^-?\d+$/.test(current)) {
    throw new Error('ERR value is not an integer or out of range');
  }
  const next = Number(current ?? 0) + delta;
  if (!Number.isSafeInteger(next)) {
    throw new Error('ERR increment or decrement would overflow');
  }
  store.write(key, String(next), store.expiresAt(key));
  return next;
}

function commandExpire(store, args, milliseconds) {
  if (args.length < 2 || args.length > 3) throw wrongArgs(milliseconds ? 'pexpire' : 'expire');
  const [key, raw, rawFlag] = args;
  const amount = positiveInteger(raw, 'expire time');
  const existingValue = store.read(key);
  if (existingValue === null) return 0;

  const currentExpiresAt = store.expiresAt(key);
  const nextExpiresAt = Date.now() + (milliseconds ? amount : amount * 1000);
  if (rawFlag !== undefined) {
    const flag = rawFlag.toUpperCase();
    if (flag === 'NX') {
      if (currentExpiresAt !== null) return 0;
    } else if (flag === 'XX') {
      if (currentExpiresAt === null) return 0;
    } else if (flag === 'GT') {
      if (currentExpiresAt === null || nextExpiresAt <= currentExpiresAt) return 0;
    } else if (flag === 'LT') {
      if (currentExpiresAt !== null && nextExpiresAt >= currentExpiresAt) return 0;
    } else {
      throw new Error(`ERR Unsupported option ${rawFlag}`);
    }
  }

  store.write(key, existingValue, nextExpiresAt);
  return 1;
}

function commandTtl(store, args, milliseconds) {
  if (args.length !== 1) throw wrongArgs(milliseconds ? 'pttl' : 'ttl');
  const expiresAt = store.expiresAt(args[0]);
  if (expiresAt === null) return store.read(args[0]) === null ? -2 : -1;
  const remaining = Math.max(0, expiresAt - Date.now());
  return milliseconds ? remaining : Math.round(remaining / 1000);
}

/**
 * The Cloud Sync replace path uses a compare-and-swap Lua script. Rather than
 * shipping a Lua interpreter, recognise the script by the calls it makes and
 * execute the equivalent operation. Return tokens are read from the script so
 * an edited copy still round-trips its own strings.
 */
function evaluateScript(store, args) {
  const script = args[0] ?? '';
  const keyCount = Number(args[1]);
  if (!Number.isInteger(keyCount) || keyCount < 0) {
    throw new Error('ERR value is not an integer or out of range');
  }
  if (args.length < 2 + keyCount) {
    throw new Error("ERR Number of keys can't be greater than number of args");
  }

  const keys = args.slice(2, 2 + keyCount);
  const argv = args.slice(2 + keyCount);
  const compareAndSwap =
    /redis\.call\(\s*['"]GET['"]/i.test(script) &&
    /redis\.call\(\s*['"]SET['"]/i.test(script) &&
    /['"]EX['"]/i.test(script) &&
    /ARGV\[1\]/.test(script) &&
    /ARGV\[2\]/.test(script);

  if (!compareAndSwap || keys.length < 1) {
    throw new Error('ERR the local Upstash stub only supports the Cloud Sync compare-and-swap EVAL script');
  }

  const tokens = [...script.matchAll(/return\s+['"]([^'"]*)['"]/g)].map((match) => match[1]);
  const missingToken = tokens.find((token) => /missing/i.test(token)) ?? 'MISSING';
  const changedToken = tokens.find((token) => /changed/i.test(token)) ?? 'CHANGED';
  const updatedToken = tokens.find((token) => /updated/i.test(token)) ?? 'UPDATED';

  const key = keys[0];
  const expected = argv[0] ?? '';
  const next = argv[1] ?? '';
  const ttlSeconds = Number(argv[2]);
  if (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error("ERR invalid expire time in 'set' command");
  }

  const existing = store.read(key);
  if (existing === null) return missingToken;
  if (existing !== expected) return changedToken;
  store.write(key, next, Date.now() + ttlSeconds * 1000);
  return updatedToken;
}

function execute(store, rawCommand) {
  if (!Array.isArray(rawCommand) || rawCommand.length === 0) {
    throw new Error('ERR empty command');
  }
  const command = String(rawCommand[0]).toUpperCase();
  const args = rawCommand.slice(1).map((value) => (value === null || value === undefined ? '' : String(value)));

  switch (command) {
    case 'PING':
      return args.length > 0 ? args[0] : 'PONG';
    case 'ECHO':
      if (args.length !== 1) throw wrongArgs('echo');
      return args[0];
    case 'GET':
      if (args.length !== 1) throw wrongArgs('get');
      return store.read(args[0]);
    case 'SET':
      return commandSet(store, args);
    case 'DEL':
    case 'UNLINK':
      if (args.length === 0) throw wrongArgs(command);
      return args.reduce((total, key) => total + store.remove(key), 0);
    case 'EXISTS':
      if (args.length === 0) throw wrongArgs('exists');
      return args.reduce((total, key) => total + (store.read(key) === null ? 0 : 1), 0);
    case 'INCR':
      if (args.length !== 1) throw wrongArgs('incr');
      return commandIncr(store, args[0], 1);
    case 'DECR':
      if (args.length !== 1) throw wrongArgs('decr');
      return commandIncr(store, args[0], -1);
    case 'MGET':
      if (args.length === 0) throw wrongArgs('mget');
      return args.map((key) => store.read(key));
    case 'MSET': {
      if (args.length === 0 || args.length % 2 !== 0) throw wrongArgs('mset');
      for (let index = 0; index < args.length; index += 2) store.write(args[index], args[index + 1]);
      return 'OK';
    }
    case 'EXPIRE':
      return commandExpire(store, args, false);
    case 'PEXPIRE':
      return commandExpire(store, args, true);
    case 'TTL':
      return commandTtl(store, args, false);
    case 'PTTL':
      return commandTtl(store, args, true);
    case 'PERSIST': {
      if (args.length !== 1) throw wrongArgs('persist');
      const value = store.read(args[0]);
      if (value === null || store.expiresAt(args[0]) === null) return 0;
      store.write(args[0], value, null);
      return 1;
    }
    case 'TYPE':
      if (args.length !== 1) throw wrongArgs('type');
      return store.read(args[0]) === null ? 'none' : 'string';
    case 'DBSIZE':
      store.purgeExpired();
      return store.byteLength();
    case 'KEYS':
      if (args.length !== 1) throw wrongArgs('keys');
      return store.keys(args[0]);
    case 'SCAN': {
      const matchIndex = args.findIndex((argument) => argument.toUpperCase() === 'MATCH');
      const pattern = matchIndex >= 0 ? args[matchIndex + 1] ?? '*' : '*';
      return ['0', store.keys(pattern)];
    }
    case 'FLUSHDB':
    case 'FLUSHALL':
      store.entries.clear();
      store.touch();
      return 'OK';
    case 'EVAL':
      return evaluateScript(store, args);
    default:
      throw new Error(`ERR unknown command '${command.toLowerCase()}'`);
  }
}

function readBody(request) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    request.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        rejectBody(new Error('ERR request body too large'));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    request.on('error', rejectBody);
  });
}

async function readJsonBody(request) {
  const raw = await readBody(request);
  if (!raw) throw new Error('ERR empty request body');
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error('ERR request body is not valid JSON');
  }
}

function sendJson(response, status, payload) {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
  });
  response.end(body);
}

function isAuthorized(request, token) {
  const header = request.headers.authorization ?? '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  return Boolean(match && match[1].trim() === token);
}

/**
 * Starts the stub. `port: 0` picks a free port, which the tests use.
 */
export async function startUpstashStub(options = {}) {
  const host = options.host ?? process.env.UPSTASH_STUB_HOST ?? DEFAULT_HOST;
  const requestedPort = Number(options.port ?? process.env.UPSTASH_STUB_PORT ?? DEFAULT_PORT);
  const token = options.token ?? process.env.UPSTASH_STUB_TOKEN ?? DEFAULT_TOKEN;
  const dataFile = options.dataFile ?? process.env.UPSTASH_STUB_DATA ?? DEFAULT_DATA_FILE;
  const store = new StubStore(dataFile);

  const server = createServer(async (request, response) => {
    try {
      if (!isAuthorized(request, token)) {
        sendJson(response, 401, { error: 'Unauthorized' });
        return;
      }

      const url = new URL(request.url ?? '/', 'http://upstash-stub.local');
      const segments = url.pathname
        .split('/')
        .slice(1)
        .map((segment) => {
          try {
            return decodeURIComponent(segment);
          } catch {
            return segment;
          }
        });
      const isRoot = segments.length === 1 && segments[0] === '';
      const route = segments[0]?.toLowerCase();

      if (request.method === 'POST' && (route === 'pipeline' || route === 'multi-exec')) {
        const commands = await readJsonBody(request);
        if (!Array.isArray(commands)) {
          sendJson(response, 400, { error: 'ERR pipeline body must be an array of commands' });
          return;
        }
        const results = commands.map((command) => {
          try {
            return { result: execute(store, command) };
          } catch (error) {
            return { error: messageFrom(error) };
          }
        });
        sendJson(response, 200, results);
        return;
      }

      if (request.method === 'POST' && isRoot) {
        const command = await readJsonBody(request);
        if (!Array.isArray(command)) {
          sendJson(response, 400, { error: 'ERR body must be a command array' });
          return;
        }
        try {
          sendJson(response, 200, { result: execute(store, command) });
        } catch (error) {
          sendJson(response, 400, { error: messageFrom(error) });
        }
        return;
      }

      if (isRoot) {
        sendJson(response, 400, { error: 'ERR empty command' });
        return;
      }

      const command = [segments[0], ...segments.slice(1)];
      try {
        sendJson(response, 200, { result: execute(store, command) });
      } catch (error) {
        sendJson(response, 400, { error: messageFrom(error) });
      }
    } catch (error) {
      sendJson(response, 400, { error: messageFrom(error) });
    }
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(requestedPort, host, () => {
      server.off('error', rejectListen);
      resolveListen();
    });
  });

  const address = server.address();
  const port = address && typeof address === 'object' ? address.port : requestedPort;
  const url = `http://${host}:${port}`;
  const sweeper = setInterval(() => store.purgeExpired(), 30_000);
  sweeper.unref();

  return {
    url,
    token,
    port,
    server,
    close: async () => {
      clearInterval(sweeper);
      await new Promise((resolveClose) => server.close(() => resolveClose()));
      store.flush();
    },
  };
}

const directEntry = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : '';
if (import.meta.url === directEntry) {
  startUpstashStub()
    .then((stub) => {
      const dataFile = resolve(process.env.UPSTASH_STUB_DATA ?? DEFAULT_DATA_FILE);
      console.log(`[upstash-stub] listening on ${stub.url}`);
      console.log('[upstash-stub] keep these in .env.local:');
      console.log(`UPSTASH_REDIS_REST_URL=${stub.url}`);
      console.log(`UPSTASH_REDIS_REST_TOKEN=${stub.token}`);
      console.log(`[upstash-stub] store: ${dataFile}`);
      console.log('[upstash-stub] Ctrl+C to stop. Run "npm run clean:stub" to delete the store.');

      let shuttingDown = false;
      const shutdown = async (signal) => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`\n[upstash-stub] ${signal} received, flushing store and exiting`);
        await stub.close();
        process.exit(0);
      };
      process.on('SIGINT', () => void shutdown('SIGINT'));
      process.on('SIGTERM', () => void shutdown('SIGTERM'));
    })
    .catch((error) => {
      console.error(`[upstash-stub] failed to start: ${messageFrom(error)}`);
      process.exit(1);
    });
}

// Exported for the clean script; keeps the default path in one place.
export const STUB_DATA_FILE = DEFAULT_DATA_FILE;
export function removeUpstashStubData(dataFile = process.env.UPSTASH_STUB_DATA ?? DEFAULT_DATA_FILE) {
  rmSync(resolve(dataFile), { force: true });
  rmSync(`${resolve(dataFile)}.tmp`, { force: true });
}
