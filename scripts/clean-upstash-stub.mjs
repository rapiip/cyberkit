#!/usr/bin/env node
/**
 * Deletes the file-backed store created by scripts/upstash-stub.mjs.
 * Only the stub's own data file is touched.
 */
import { removeUpstashStubData } from './upstash-stub.mjs';

removeUpstashStubData();
console.log('[upstash-stub] local store deleted');
