'use client';

import { useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Link from 'next/link';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronRight,
  Code,
  Fingerprint,
  FlaskConical,
  RotateCcw,
  Shield,
} from 'lucide-react';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

const LAB_ID = 'jwt';

const VALID_HEADER = JSON.stringify({ alg: 'HS256', typ: 'JWT' }, null, 2);
const VALID_PAYLOAD = JSON.stringify({ sub: 'user_42', email: 'alice@sandbox.example', role: 'user' }, null, 2);
const VALID_SIGNATURE = '8xK9pQ2vL7nR4mT1wZ5cB3jF6hN0yD9sE2uG4vA7kP8';

function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const CANONICAL_SIGNED_INPUT = `${toBase64Url(JSON.stringify(JSON.parse(VALID_HEADER)))}.${toBase64Url(JSON.stringify(JSON.parse(VALID_PAYLOAD)))}`;

interface VerifyOutcome {
  status: number;
  body: string;
  forgedAdmin: boolean;
  rejected: boolean;
  reason: string;
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

export default function JwtLabClient() {
  const { completed, markComplete } = useLabProgress(LAB_ID);
  const [headerJson, setHeaderJson] = useState(VALID_HEADER);
  const [payloadJson, setPayloadJson] = useState(VALID_PAYLOAD);
  const [signature, setSignature] = useState(VALID_SIGNATURE);
  const [strictVerify, setStrictVerify] = useState(false);
  const [outcome, setOutcome] = useState<VerifyOutcome | null>(null);

  const parsedHeader = useMemo(() => parseJsonObject(headerJson), [headerJson]);
  const parsedPayload = useMemo(() => parseJsonObject(payloadJson), [payloadJson]);

  const encodedParts = useMemo(() => {
    const h = toBase64Url(parsedHeader ? JSON.stringify(parsedHeader) : headerJson);
    const p = toBase64Url(parsedPayload ? JSON.stringify(parsedPayload) : payloadJson);
    return { header: h, payload: p, signature: signature.trim() };
  }, [headerJson, payloadJson, parsedHeader, parsedPayload, signature]);

  const signatureMatchesOriginal =
    `${encodedParts.header}.${encodedParts.payload}` === CANONICAL_SIGNED_INPUT &&
    encodedParts.signature === VALID_SIGNATURE;

  const handleSendToken = () => {
    if (!parsedHeader || !parsedPayload) {
      setOutcome({
        status: 400,
        body: '{\n  "error": "Malformed JWT JSON in header or payload"\n}',
        forgedAdmin: false,
        rejected: true,
        reason: 'Fix the JSON syntax in the header or payload editor before sending the token.',
      });
      return;
    }

    const alg = typeof parsedHeader.alg === 'string' ? parsedHeader.alg : '';
    const role = typeof parsedPayload.role === 'string' ? parsedPayload.role : 'unknown';

    if (strictVerify) {
      if (alg !== 'HS256') {
        setOutcome({
          status: 401,
          body: JSON.stringify(
            {
              error: 'Unauthorized',
              detail: `Disallowed JWT algorithm "${alg || 'missing'}". Server allowlist requires HS256.`,
            },
            null,
            2,
          ),
          forgedAdmin: false,
          rejected: true,
          reason: 'Strict algorithm allowlisting rejected alg=none or unexpected algorithms before verifying the signature.',
        });
        return;
      }

      if (!signatureMatchesOriginal) {
        setOutcome({
          status: 401,
          body: JSON.stringify(
            {
              error: 'Unauthorized',
              detail: 'HMAC-SHA256 signature verification failed. Claims were modified without the signing secret.',
            },
            null,
            2,
          ),
          forgedAdmin: false,
          rejected: true,
          reason: 'Recomputing HMAC-SHA256 over header.payload failed to match the token signature, blocking the forged claims.',
        });
        return;
      }

      if (role !== 'admin') {
        setOutcome({
          status: 403,
          body: JSON.stringify(
            {
              error: 'Forbidden',
              detail: `Valid signature for ${String(parsedPayload.sub || 'user')}, but role "${role}" lacks admin access.`,
            },
            null,
            2,
          ),
          forgedAdmin: false,
          rejected: true,
          reason: 'The original unmodified token verified cleanly, and the server properly denied admin export for a standard user role.',
        });
        return;
      }
    }

    // Vulnerable mode: trusts jwt.decode() / accepts alg=none without signature check.
    if (role === 'admin') {
      markComplete(LAB_ID);
      setOutcome({
        status: 200,
        body: JSON.stringify(
          {
            access: 'GRANTED (ADMIN)',
            exportedRecords: 1482,
            acceptedAlg: alg || 'missing',
            signatureVerified: false,
            claims: parsedPayload,
          },
          null,
          2,
        ),
        forgedAdmin: true,
        rejected: false,
        reason:
          alg.toLowerCase() === 'none'
            ? 'The endpoint accepted an unsigned alg=none token and trusted the forged role="admin" claim.'
            : 'The endpoint called jwt.decode() instead of jwt.verify(), trusting modified payload claims even though the signature no longer matches.',
      });
      return;
    }

    setOutcome({
      status: 403,
      body: JSON.stringify(
        {
          error: 'Forbidden',
          detail: `Authenticated as role "${role}". Admin role required for /api/admin/export.`,
        },
        null,
        2,
      ),
      forgedAdmin: false,
      rejected: true,
      reason: 'The token still carries role="user". Try modifying the payload role to "admin" (or switching alg to "none") while verification is off.',
    });
  };

  const applyForgeAdmin = () => {
    setHeaderJson(VALID_HEADER);
    setPayloadJson(JSON.stringify({ sub: 'user_42', email: 'alice@sandbox.example', role: 'admin' }, null, 2));
    setSignature(VALID_SIGNATURE);
  };

  const applyAlgNone = () => {
    setHeaderJson(JSON.stringify({ alg: 'none', typ: 'JWT' }, null, 2));
    setPayloadJson(JSON.stringify({ sub: 'user_42', email: 'alice@sandbox.example', role: 'admin' }, null, 2));
    setSignature('');
  };

  const resetLab = () => {
    setHeaderJson(VALID_HEADER);
    setPayloadJson(VALID_PAYLOAD);
    setSignature(VALID_SIGNATURE);
    setStrictVerify(false);
    setOutcome(null);
  };

  return (
    <div className="page-shell-tight max-w-6xl space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/labs" className="hover:text-foreground">Labs</Link>
        <ChevronRight size={12} />
        <span className="text-foreground">JWT Manipulation Lab</span>
      </div>

      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="flex items-center gap-3 text-2xl font-bold">
          <FlaskConical className="text-cyber-cyan" size={24} />
          JWT Manipulation Lab
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          JSON Web Tokens are Base64URL-encoded, not encrypted. Anyone can edit claims in the payload — security relies
          entirely on verifying the cryptographic signature against a pinned algorithm allowlist.
        </p>
      </motion.div>

      <div className="glass-card flex items-start gap-3 border-status-warn/20 p-4 text-xs" role="note">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-cyber-amber" />
        <span className="text-muted-foreground">
          <strong className="text-cyber-amber">Simulation only.</strong> All token encoding and endpoint checks run
          locally in this browser tab. Need to inspect or verify a real token? Open the{' '}
          <Link href="/workspaces/jwt-inspector" className="inline-flex items-center gap-0.5 text-cyber-cyan underline underline-offset-2 hover:text-foreground">
            JWT Inspector workspace <ArrowUpRight size={11} />
          </Link>
          .
        </span>
      </div>

      <LabCompleteBanner completed={completed} onReset={resetLab} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-6">
          <div className="glass-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                <Fingerprint size={16} className="text-cyber-cyan" /> Token Forgery Workbench
              </h2>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={applyForgeAdmin}
                  className="rounded-md border border-border bg-[color:var(--panel-subtle)] px-2 py-1 font-mono text-xs text-muted-foreground hover:border-border-bright hover:text-foreground"
                >
                  Forge role: admin
                </button>
                <button
                  type="button"
                  onClick={applyAlgNone}
                  className="rounded-md border border-border bg-[color:var(--panel-subtle)] px-2 py-1 font-mono text-xs text-muted-foreground hover:border-border-bright hover:text-foreground"
                >
                  alg: none downgrade
                </button>
              </div>
            </div>

            <form
              onSubmit={(event) => {
                event.preventDefault();
                handleSendToken();
              }}
              className="space-y-3"
            >
              <div>
                <label htmlFor="jwt-header" className="mb-1 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Header JSON
                </label>
                <textarea
                  id="jwt-header"
                  value={headerJson}
                  onChange={(event) => setHeaderJson(event.target.value)}
                  rows={3}
                  spellCheck={false}
                  className="input-cyber p-2.5 font-mono text-xs"
                />
              </div>

              <div>
                <label htmlFor="jwt-payload" className="mb-1 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Payload Claims JSON
                </label>
                <textarea
                  id="jwt-payload"
                  value={payloadJson}
                  onChange={(event) => setPayloadJson(event.target.value)}
                  rows={4}
                  spellCheck={false}
                  className="input-cyber p-2.5 font-mono text-xs"
                />
              </div>

              <div>
                <label htmlFor="jwt-signature" className="mb-1 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Signature Segment (Base64URL)
                </label>
                <input
                  id="jwt-signature"
                  value={signature}
                  onChange={(event) => setSignature(event.target.value)}
                  placeholder="(empty for alg=none)"
                  spellCheck={false}
                  className="input-cyber p-2.5 font-mono text-xs"
                />
              </div>

              <div className="rounded-lg border border-border bg-background p-3 font-mono text-[11px] break-all">
                <span className="text-cyber-red">{encodedParts.header}</span>
                <span className="text-muted-foreground">.</span>
                <span className="text-cyber-purple">{encodedParts.payload}</span>
                <span className="text-muted-foreground">.</span>
                <span className="text-cyber-cyan">{encodedParts.signature || '(unsigned)'}</span>
              </div>

              <button type="submit" className="btn-cyber btn-primary w-full text-xs">
                Send Bearer Token to GET /api/admin/export
              </button>
            </form>

            <div className="border-t border-border pt-4">
              <div className="flex items-start gap-3">
                <button
                  type="button"
                  role="switch"
                  aria-checked={strictVerify}
                  aria-label="Strict JWT Verification"
                  onClick={() => setStrictVerify((current) => !current)}
                  className={`mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                    strictVerify ? 'border-status-pass/40 bg-status-pass/30' : 'border-status-fail/40 bg-status-fail/30'
                  }`}
                >
                  <span
                    className={`h-3.5 w-3.5 rounded-full bg-foreground transition-transform ${
                      strictVerify ? 'translate-x-[18px]' : 'translate-x-[3px]'
                    }`}
                  />
                </button>
                <div className="text-xs">
                  <span className="block font-semibold text-foreground">
                    Strict Signature &amp; Algorithm Verification (HS256 allowlist)
                  </span>
                  <span className="text-muted-foreground">
                    {strictVerify
                      ? 'Active: rejects alg=none and verifies the HMAC-SHA256 signature before reading role claims.'
                      : 'Disabled (vulnerable): server calls jwt.decode() without verifying the signature.'}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="space-y-4 lg:col-span-6">
          <div className="glass-card p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-foreground">API Response</h2>
              {outcome && (
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-xs ${
                    outcome.forgedAdmin
                      ? 'border-status-fail/30 bg-status-fail/10 text-status-fail'
                      : outcome.status === 401
                        ? 'border-status-pass/30 bg-status-pass/10 text-status-pass'
                        : 'border-border bg-[color:var(--panel-subtle)] text-muted-foreground'
                  }`}
                >
                  HTTP {outcome.status}
                </span>
              )}
            </div>

            <AnimatePresence mode="wait">
              {outcome ? (
                <motion.div
                  key={`${outcome.status}:${strictVerify}:${outcome.forgedAdmin}`}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                  className="space-y-3"
                >
                  <pre className="min-h-[132px] overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
                    {outcome.body}
                  </pre>
                  <p
                    className={`text-xs leading-relaxed ${
                      outcome.forgedAdmin
                        ? 'text-status-fail'
                        : outcome.status === 401
                          ? 'text-status-pass'
                          : 'text-muted-foreground'
                    }`}
                    role="status"
                    aria-live="polite"
                  >
                    {outcome.forgedAdmin && <strong className="text-status-fail">Privilege escalation succeeded. </strong>}
                    {outcome.status === 401 && <strong className="text-status-pass">Forgery blocked. </strong>}
                    {outcome.reason}
                  </p>
                </motion.div>
              ) : (
                <motion.p
                  key="idle"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="min-h-[132px] rounded-lg border border-dashed border-border p-3 text-xs text-muted-foreground"
                >
                  Edit the JWT header or payload (or pick a quick preset) and send it to{' '}
                  <code className="font-mono">/api/admin/export</code>.
                </motion.p>
              )}
            </AnimatePresence>
          </div>

          <AnimatePresence>
            {outcome?.forgedAdmin && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="glass-card space-y-2 border-status-fail/25 p-5"
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-status-fail">
                  <AlertTriangle size={16} /> Forged admin claim accepted
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Now enable Strict Signature &amp; Algorithm Verification and re-send the exact same forged token to see
                  HTTP 401 reject both tampered payloads and <code className="font-mono">alg: &quot;none&quot;</code>.
                </p>
              </motion.div>
            )}
            {outcome?.status === 401 && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="glass-card space-y-2 border-status-pass/25 p-5"
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-status-pass">
                  <CheckCircle2 size={16} /> Strict verification rejected the tampered token
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Pinning the expected algorithm on the server and verifying the cryptographic signature guarantees claims
                  cannot be forged client-side.
                </p>
              </motion.div>
            )}
          </AnimatePresence>

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Code size={16} className="text-cyber-cyan" /> Vulnerable vs hardened verification
            </h2>
            <pre className="overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
{strictVerify
  ? `// Hardened: pin allowed algorithms and verify signature + exp/iss/aud
const payload = jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256'],
  issuer: 'auth.sandbox.example',
  audience: 'api.sandbox.example',
});
if (payload.role !== 'admin') return res.status(403).end();`
  : `// Vulnerable: decode() skips signature verification entirely!
const payload = jwt.decode(token);
if (payload?.role === 'admin') return res.json(exportSensitiveData());`}
            </pre>
          </div>

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-status-pass">
              <Shield size={16} /> Mitigation checklist
            </h2>
            <ul className="space-y-2 border-l border-status-pass/30 pl-3 text-xs leading-relaxed text-muted-foreground">
              <li>Never use <span className="font-mono">jwt.decode()</span> for authentication or authorization decisions — always verify the signature first.</li>
              <li>Pin an explicit server-side algorithm allowlist (for example <span className="font-mono">algorithms: [&apos;RS256&apos;]</span> or <span className="font-mono">[&apos;ES256&apos;]</span>) and reject <span className="font-mono">alg: &quot;none&quot;</span>.</li>
              <li>Ignore untrusted header parameters like <span className="font-mono">jku</span>, <span className="font-mono">x5u</span>, and embedded <span className="font-mono">jwk</span>; resolve keys only from server-configured JWKS matching <span className="font-mono">kid</span>.</li>
              <li>Validate <span className="font-mono">exp</span>, <span className="font-mono">nbf</span>, <span className="font-mono">iss</span>, and <span className="font-mono">aud</span> claims, and keep token lifetimes short.</li>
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
