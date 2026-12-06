#!/usr/bin/env node
/**
 * Starts Next.js in development mode and, when `UPSTASH_REDIS_REST_URL` points
 * to a loopback address (such as `http://127.0.0.1:8079`), automatically starts
 * the local file-backed Upstash Redis REST stub in the same terminal session.
 *
 * When Next.js exits (or receives Ctrl+C), the local stub shuts down cleanly.
 * Set `CYBERKIT_NO_REDIS_STUB=1` to skip auto-starting the stub.
 */
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { startUpstashStub } from './upstash-stub.mjs';

const require = createRequire(import.meta.url);
const nextBin = require.resolve('next/dist/bin/next');

function parseEnvFile(filePath) {
  if (!existsSync(filePath)) return {};
  const entries = {};
  const raw = readFileSync(filePath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    entries[key] = value;
  }
  return entries;
}

function loadMergedEnv() {
  const fromEnv = parseEnvFile(resolve('.env'));
  const fromLocal = parseEnvFile(resolve('.env.local'));
  return { ...fromEnv, ...fromLocal, ...process.env };
}

function parseLoopbackUpstash(env) {
  if (env.CYBERKIT_NO_REDIS_STUB === '1' || env.CYBERKIT_NO_REDIS_STUB === 'true') {
    return null;
  }
  const rawUrl = (env.UPSTASH_REDIS_REST_URL || '').trim();
  const token = (env.UPSTASH_REDIS_REST_TOKEN || '').trim() || 'cyberkit-local-dev';
  if (!rawUrl) return null;

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  const isLoopback =
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  if (!isLoopback) return null;

  const port = parsed.port ? Number(parsed.port) : 8079;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;

  return {
    host: parsed.hostname === 'localhost' ? '127.0.0.1' : parsed.hostname,
    port,
    token,
    url: rawUrl.replace(/\/+$/, ''),
  };
}

async function isStubReachable(url, token) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 1200);
  try {
    const res = await fetch(`${url}/get/cyberkit:health`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  const env = loadMergedEnv();
  const stubTarget = parseLoopbackUpstash(env);
  let runningStub = null;

  if (stubTarget) {
    const alreadyUp = await isStubReachable(stubTarget.url, stubTarget.token);
    if (alreadyUp) {
      console.log(`[cyberkit:dev] Reusing local Upstash Redis stub at ${stubTarget.url}`);
    } else {
      try {
        runningStub = await startUpstashStub({
          host: stubTarget.host,
          port: stubTarget.port,
          token: stubTarget.token,
        });
        console.log(`[cyberkit:dev] Local Upstash Redis stub started at ${runningStub.url}`);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        console.warn(`[cyberkit:dev] Could not start local Upstash stub (${message}); continuing with in-memory fallback.`);
      }
    }
  }

  const forwardedArgs = process.argv.slice(2);
  const hasExplicitPort = forwardedArgs.some(
    (arg) => arg === '-p' || arg === '--port' || arg.startsWith('--port=') || arg.startsWith('-p=')
  );
  const nextArgs = ['dev', ...(hasExplicitPort ? [] : ['-p', '3001']), ...forwardedArgs];

  const child = spawn(process.execPath, [nextBin, ...nextArgs], {
    stdio: 'inherit',
    env: process.env,
  });

  let shuttingDown = false;
  const cleanup = async (exitCode) => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (runningStub) {
      await runningStub.close().catch(() => {});
    }
    process.exit(exitCode);
  };

  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => {
      if (!child.killed) {
        child.kill(signal);
      }
    });
  }

  child.on('exit', (code, signal) => {
    void cleanup(signal ? 1 : (code ?? 0));
  });

  child.on('error', (err) => {
    console.error('[cyberkit:dev] Failed to launch Next.js:', err);
    void cleanup(1);
  });
}

void main();
