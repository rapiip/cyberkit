'use client';

import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Link from 'next/link';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Code,
  FlaskConical,
  Globe,
  RotateCcw,
  Server,
  Shield,
} from 'lucide-react';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

const LAB_ID = 'ssrf';

interface SampleTarget {
  label: string;
  url: string;
}

const SAMPLE_TARGETS: SampleTarget[] = [
  { label: 'Public API', url: 'https://example.com/status' },
  { label: 'AWS IMDSv1 Metadata', url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' },
  { label: 'Localhost Redis', url: 'http://127.0.0.1:6379/' },
  { label: 'IPv4-mapped IPv6', url: 'http://[::ffff:127.0.0.1]/admin' },
  { label: 'Decimal IP Loopback', url: 'http://2130706433/internal' },
];

interface SimulatedFetchResult {
  requestedUrl: string;
  resolvedIp: string;
  classification: 'public' | 'metadata' | 'loopback' | 'private' | 'invalid-scheme' | 'invalid-url';
  status: number;
  body: string;
  leaked: boolean;
  blocked: boolean;
  reason: string;
}

function classifyHost(hostname: string): {
  resolvedIp: string;
  classification: 'public' | 'metadata' | 'loopback' | 'private';
} {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === '::ffff:169.254.169.254' || host === '::ffff:a9fe:a9fe' || host.startsWith('64:ff9b::169.254.') || host.startsWith('64:ff9b::a9fe:')) {
    return { resolvedIp: '169.254.169.254 (link-local cloud metadata)', classification: 'metadata' };
  }

  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host.startsWith('127.') ||
    host === '::1' ||
    host === '0.0.0.0' ||
    host === '::ffff:127.0.0.1' ||
    host === '::ffff:7f00:1' ||
    host === '2130706433' ||
    host === '0x7f000001' ||
    host.startsWith('64:ff9b::127.') ||
    host.startsWith('64:ff9b::7f00:')
  ) {
    return { resolvedIp: '127.0.0.1 (loopback)', classification: 'loopback' };
  }

  if (
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host.endsWith('.internal') ||
    host.endsWith('.local') ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80:')
  ) {
    return { resolvedIp: '10.0.14.22 (RFC 1918 private network)', classification: 'private' };
  }

  return { resolvedIp: '93.184.216.34 (public routable)', classification: 'public' };
}

function simulateServerFetch(rawUrl: string, enforceGuard: boolean): SimulatedFetchResult {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      requestedUrl: trimmed || '(empty)',
      resolvedIp: 'n/a',
      classification: 'invalid-url',
      status: 400,
      body: '{\n  "error": "Invalid URL syntax"\n}',
      leaked: false,
      blocked: true,
      reason: 'The URL parser rejected the input before any outbound connection occurred.',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    if (enforceGuard) {
      return {
        requestedUrl: trimmed,
        resolvedIp: 'n/a',
        classification: 'invalid-scheme',
        status: 403,
        body: '{\n  "error": "Blocked by SSRF guard: only http and https schemes are allowed"\n}',
        leaked: false,
        blocked: true,
        reason: `The egress guard rejected the ${parsed.protocol} scheme before opening a socket.`,
      };
    }
    return {
      requestedUrl: trimmed,
      resolvedIp: 'local-filesystem',
      classification: 'invalid-scheme',
      status: 200,
      body: 'root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/srv/app:/bin/sh',
      leaked: true,
      blocked: false,
      reason: `Without scheme allowlisting, the fetcher honored ${parsed.protocol} and exposed local host data.`,
    };
  }

  const { resolvedIp, classification } = classifyHost(parsed.hostname);

  if (enforceGuard && classification !== 'public') {
    return {
      requestedUrl: trimmed,
      resolvedIp,
      classification,
      status: 403,
      body: JSON.stringify(
        {
          error: 'Blocked by SSRF guard',
          resolvedIp,
          policy: 'Private, loopback, link-local, and NAT64/mapped internal ranges are denied after DNS resolution.',
        },
        null,
        2,
      ),
      leaked: false,
      blocked: true,
      reason: 'The server resolved the hostname first, checked the resulting IP against RFC 1918 / loopback / link-local ranges, and aborted the outbound request.',
    };
  }

  if (classification === 'metadata') {
    return {
      requestedUrl: trimmed,
      resolvedIp,
      classification,
      status: 200,
      body: JSON.stringify(
        {
          Role: 'prod-web-instance-role',
          AccessKeyId: 'ASIA_SIMULATED_TRAINING_KEY',
          SecretAccessKey: 'SIMULATED_SECRET_NEVER_REAL',
          Token: 'SIMULATED_SESSION_TOKEN_IMDSV1',
          Expiration: '2026-12-06T23:59:59Z',
        },
        null,
        2,
      ),
      leaked: true,
      blocked: false,
      reason: 'The server fetched the cloud instance metadata service (169.254.169.254) on the attacker’s behalf and returned temporary IAM credentials.',
    };
  }

  if (classification === 'loopback') {
    const isRedis = parsed.port === '6379';
    return {
      requestedUrl: trimmed,
      resolvedIp,
      classification,
      status: 200,
      body: isRedis
        ? '-ERR wrong number of arguments for command\n# Simulated Redis banner on 127.0.0.1:6379 (no auth)'
        : JSON.stringify(
            {
              service: 'internal-admin-panel',
              bind: '127.0.0.1',
              status: 'exposed via SSRF loopback pivot',
            },
            null,
            2,
          ),
      leaked: true,
      blocked: false,
      reason: 'Even though the service only listens on localhost, the server itself made the request and bridged external access into the loopback interface.',
    };
  }

  if (classification === 'private') {
    return {
      requestedUrl: trimmed,
      resolvedIp,
      classification,
      status: 200,
      body: JSON.stringify(
        {
          service: 'internal-metrics-api',
          network: '10.0.14.0/24',
          env: 'production-vpc',
        },
        null,
        2,
      ),
      leaked: true,
      blocked: false,
      reason: 'The server pivoted into the private VPC subnet and returned an internal-only service response.',
    };
  }

  return {
    requestedUrl: trimmed,
    resolvedIp,
    classification: 'public',
    status: 200,
    body: JSON.stringify(
      {
        status: 'ok',
        title: 'Example Domain Status',
        source: parsed.hostname,
      },
      null,
      2,
    ),
    leaked: false,
    blocked: false,
    reason: 'The URL resolved to a public routable IP address and returned a normal HTTP 200 preview.',
  };
}

export default function SsrfClient() {
  const { completed, markComplete } = useLabProgress(LAB_ID);
  const [targetUrl, setTargetUrl] = useState('https://example.com/status');
  const [enforceGuard, setEnforceGuard] = useState(false);
  const [result, setResult] = useState<SimulatedFetchResult | null>(null);

  const handleFetch = () => {
    const outcome = simulateServerFetch(targetUrl, enforceGuard);
    setResult(outcome);
    if (outcome.leaked) {
      markComplete(LAB_ID);
    }
  };

  const resetLab = () => {
    setTargetUrl('https://example.com/status');
    setEnforceGuard(false);
    setResult(null);
  };

  return (
    <div className="page-shell-tight max-w-6xl space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/labs" className="hover:text-foreground">Labs</Link>
        <ChevronRight size={12} />
        <span className="text-foreground">SSRF Lab</span>
      </div>

      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="flex items-center gap-3 text-2xl font-bold">
          <FlaskConical className="text-cyber-red" size={24} />
          Server-Side Request Forgery (SSRF) Lab
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          When a backend fetches a user-supplied URL without validating resolved IP ranges, attackers can pivot to
          localhost services and cloud metadata endpoints. Test common bypasses, then enable egress protection.
        </p>
      </motion.div>

      <div className="glass-card flex items-start gap-3 border-status-warn/20 p-4 text-xs" role="note">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-cyber-amber" />
        <span className="text-muted-foreground">
          <strong className="text-cyber-amber">Simulation only.</strong> All responses, IP resolutions, and mock cloud
          metadata payloads are generated locally in memory. Zero outbound network requests are made.
        </span>
      </div>

      <LabCompleteBanner completed={completed} onReset={resetLab} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-6">
          <div className="glass-card p-5">
            <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Globe size={16} className="text-cyber-red" /> Webhook / URL Preview Fetcher
            </h2>

            <form
              onSubmit={(event) => {
                event.preventDefault();
                handleFetch();
              }}
            >
              <label htmlFor="ssrf-url" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                POST /api/preview &#123; &quot;url&quot;: ... &#125;
              </label>
              <div className="flex gap-2">
                <input
                  id="ssrf-url"
                  value={targetUrl}
                  onChange={(event) => setTargetUrl(event.target.value)}
                  spellCheck={false}
                  className="input-cyber flex-1 p-2.5 font-mono text-xs"
                />
                <button type="submit" className="btn-cyber btn-secondary px-4 text-xs text-cyber-red">
                  Fetch
                </button>
              </div>
            </form>

            <div className="mt-3 space-y-1.5">
              <span className="block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Sample SSRF targets
              </span>
              <div className="flex flex-wrap gap-1.5">
                {SAMPLE_TARGETS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => setTargetUrl(sample.url)}
                    className="rounded-md border border-border bg-[color:var(--panel-subtle)] px-2 py-1 font-mono text-xs text-muted-foreground transition-colors hover:border-border-bright hover:text-foreground"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="mt-4 border-t border-border pt-4">
              <div className="flex items-start gap-3">
                <button
                  type="button"
                  role="switch"
                  aria-checked={enforceGuard}
                  aria-label="SSRF Guard"
                  onClick={() => setEnforceGuard((current) => !current)}
                  className={`mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                    enforceGuard ? 'border-status-pass/40 bg-status-pass/30' : 'border-status-fail/40 bg-status-fail/30'
                  }`}
                >
                  <span
                    className={`h-3.5 w-3.5 rounded-full bg-foreground transition-transform ${
                      enforceGuard ? 'translate-x-[18px]' : 'translate-x-[3px]'
                    }`}
                  />
                </button>
                <div className="text-xs">
                  <span className="block font-semibold text-foreground">
                    SSRF Egress Guard (DNS + Private-IP Blocklist)
                  </span>
                  <span className="text-muted-foreground">
                    {enforceGuard
                      ? 'Active: enforces http/https only, resolves DNS first, and blocks loopback, link-local, RFC 1918, IPv4-mapped IPv6, and NAT64 ranges.'
                      : 'Disabled (vulnerable): backend fetches any URL string directly with no IP validation.'}
                  </span>
                </div>
              </div>
            </div>
          </div>

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Code size={16} className="text-cyber-red" /> Backend handler under test
            </h2>
            <pre className="overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
{enforceGuard
  ? `// Hardened: resolve DNS, verify every IP is public, pin socket to resolved IP
const url = assertSafeHttpUrl(req.body.url);
const ips = await dns.lookup(url.hostname, { all: true });
if (ips.some((entry) => isBlockedIp(entry.address))) {
  return res.status(403).json({ error: 'Blocked by SSRF guard' });
}
const response = await fetchPinnedIp(url, ips[0].address, { redirect: 'manual' });`
  : `// Vulnerable: trusts user-controlled URL directly
const response = await fetch(req.body.url);
return res.status(200).send(await response.text());`}
            </pre>
          </div>
        </div>

        <div className="space-y-4 lg:col-span-6">
          <div className="glass-card p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                <Server size={16} className="text-cyber-cyan" /> Server-side fetch result
              </h2>
              {result && (
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-xs ${
                    result.leaked
                      ? 'border-status-fail/30 bg-status-fail/10 text-status-fail'
                      : result.blocked
                        ? 'border-status-pass/30 bg-status-pass/10 text-status-pass'
                        : 'border-border bg-[color:var(--panel-subtle)] text-muted-foreground'
                  }`}
                >
                  HTTP {result.status}
                </span>
              )}
            </div>

            <AnimatePresence mode="wait">
              {result ? (
                <motion.div
                  key={`${result.requestedUrl}:${enforceGuard}:${result.status}`}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                  className="space-y-3"
                >
                  <div className="flex items-center justify-between rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2 font-mono text-xs">
                    <span className="text-muted-foreground">resolved_ip</span>
                    <span className={result.classification === 'public' ? 'text-foreground' : 'text-cyber-amber'}>
                      {result.resolvedIp}
                    </span>
                  </div>
                  <pre className="min-h-[132px] overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
                    {result.body}
                  </pre>
                  <p
                    className={`text-xs leading-relaxed ${
                      result.leaked
                        ? 'text-status-fail'
                        : result.blocked
                          ? 'text-status-pass'
                          : 'text-muted-foreground'
                    }`}
                    role="status"
                    aria-live="polite"
                  >
                    {result.leaked && <strong className="text-status-fail">SSRF leak triggered. </strong>}
                    {result.blocked && <strong className="text-status-pass">Blocked cleanly. </strong>}
                    {result.reason}
                  </p>
                </motion.div>
              ) : (
                <motion.p
                  key="idle"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="min-h-[132px] rounded-lg border border-dashed border-border p-3 text-xs text-muted-foreground"
                >
                  Pick a sample target (such as AWS IMDSv1 Metadata or IPv4-mapped IPv6) and click Fetch to observe how
                  the server resolves and connects to internal endpoints.
                </motion.p>
              )}
            </AnimatePresence>
          </div>

          <AnimatePresence>
            {result?.leaked && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="glass-card space-y-2 border-status-fail/25 p-5"
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-status-fail">
                  <AlertTriangle size={16} /> Internal network or metadata exposed via SSRF
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Toggle the SSRF Egress Guard ON and retry the exact same target (including obfuscated encodings like{' '}
                  <code className="font-mono">2130706433</code> and <code className="font-mono">[::ffff:127.0.0.1]</code>) to verify how IP-level checks stop bypasses.
                </p>
              </motion.div>
            )}
            {result?.blocked && result.classification !== 'invalid-url' && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="glass-card space-y-2 border-status-pass/25 p-5"
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-status-pass">
                  <CheckCircle2 size={16} /> Egress guard blocked the internal pivot
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Validating the canonical resolved IP rather than regex-matching the raw URL string defeats decimal IPs,
                  IPv4-mapped IPv6, NAT64 prefixes, and redirect chains.
                </p>
              </motion.div>
            )}
          </AnimatePresence>

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-status-pass">
              <Shield size={16} /> Mitigation checklist
            </h2>
            <ul className="space-y-2 border-l border-status-pass/30 pl-3 text-xs leading-relaxed text-muted-foreground">
              <li>Enforce an explicit <span className="font-mono">http:</span> / <span className="font-mono">https:</span> scheme allowlist and disable automatic redirects or re-validate every redirect hop.</li>
              <li>Resolve DNS once, verify every returned IPv4/IPv6 address is globally routable (blocking RFC 1918, loopback, link-local, IPv4-mapped IPv6, 6to4, and NAT64), and pin the socket to the verified IP to stop DNS rebinding.</li>
              <li>Require cloud IMDSv2 (session-token PUT header) so simple GET requests cannot read cloud instance credentials.</li>
              <li>Where possible, restrict outbound traffic with an allowlist of approved partner domains or an isolated egress proxy.</li>
            </ul>
          </div>
        </div>
      </div>

      <div className="flex justify-end">
        <button type="button" onClick={resetLab} className="btn-cyber btn-ghost text-xs">
          <RotateCcw size={12} /> Reset lab
        </button>
      </div>
    </div>
  );
}
