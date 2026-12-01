'use client';

import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Link from 'next/link';
import {
  AlertTriangle,
  ChevronRight,
  Code,
  FileText,
  FlaskConical,
  Lock,
  RotateCcw,
  Shield,
  UserRound,
} from 'lucide-react';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

const LAB_ID = 'idor';

interface Invoice {
  id: number;
  owner: string;
  ownerEmail: string;
  amount: number;
  memo: string;
}

const SESSION_USER = 'alice';

const INVOICES: Invoice[] = [
  { id: 1001, owner: 'alice', ownerEmail: 'alice@sandbox.example', amount: 128.4, memo: 'Consulting — week 12' },
  { id: 1002, owner: 'bob', ownerEmail: 'bob@sandbox.example', amount: 940.0, memo: 'Hardware reimbursement' },
  { id: 1003, owner: 'carol', ownerEmail: 'carol@sandbox.example', amount: 312.75, memo: 'Conference travel' },
  { id: 1004, owner: 'dave', ownerEmail: 'dave@sandbox.example', amount: 57.2, memo: 'Software license' },
];

interface LookupResult {
  requestedId: string;
  status: number;
  body: string;
  leaked: boolean;
  reason: string;
}

export default function IdorClient() {
  const { completed, markComplete } = useLabProgress(LAB_ID);
  const [invoiceId, setInvoiceId] = useState('1001');
  const [enforceOwnership, setEnforceOwnership] = useState(true);
  const [result, setResult] = useState<LookupResult | null>(null);

  const handleRequest = () => {
    const requested = invoiceId.trim();
    const parsed = Number(requested);

    if (!requested || !Number.isInteger(parsed)) {
      setResult({
        requestedId: requested || '(empty)',
        status: 400,
        body: '{\n  "error": "invoice id must be an integer"\n}',
        leaked: false,
        reason: 'Rejected before the lookup: the identifier was not a valid integer.',
      });
      return;
    }

    const invoice = INVOICES.find((entry) => entry.id === parsed);
    if (!invoice) {
      setResult({
        requestedId: requested,
        status: 404,
        body: '{\n  "error": "invoice not found"\n}',
        leaked: false,
        reason: 'The record does not exist. Note that 404 versus 403 already reveals which ids are real.',
      });
      return;
    }

    const ownedBySession = invoice.owner === SESSION_USER;
    if (enforceOwnership && !ownedBySession) {
      setResult({
        requestedId: requested,
        status: 403,
        body: '{\n  "error": "forbidden"\n}',
        leaked: false,
        reason: 'The ownership check compared the record owner against the session user and blocked the read.',
      });
      return;
    }

    const leaked = !ownedBySession;
    if (leaked) markComplete(LAB_ID);

    setResult({
      requestedId: requested,
      status: 200,
      body: JSON.stringify(
        {
          id: invoice.id,
          owner: invoice.ownerEmail,
          amount: invoice.amount,
          memo: invoice.memo,
        },
        null,
        2,
      ),
      leaked,
      reason: leaked
        ? 'The handler trusted the identifier from the URL. The record was returned even though it belongs to another account.'
        : 'The record belongs to the session user, so the read is legitimate.',
    });
  };

  const resetLab = () => {
    setInvoiceId('1001');
    setEnforceOwnership(true);
    setResult(null);
  };

  return (
    <div className="page-shell-tight max-w-6xl space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/labs" className="hover:text-foreground">Labs</Link>
        <ChevronRight size={12} />
        <span className="text-foreground">IDOR Lab</span>
      </div>

      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="flex items-center gap-3 text-2xl font-bold">
          <FlaskConical className="text-cyber-green" size={24} />
          IDOR Lab
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          An object identifier taken straight from the request is not an authorization decision. Fetch a simulated
          invoice by id and compare a handler with and without an ownership check.
        </p>
      </motion.div>

      <div className="glass-card flex items-start gap-3 border-status-warn/20 p-4 text-xs" role="alert">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-cyber-amber" />
        <span className="text-muted-foreground">
          <strong className="text-cyber-amber">Simulation only.</strong> The invoice table is a hardcoded local fixture.
          No request leaves this page and no real account data exists here.
        </span>
      </div>

      <LabCompleteBanner completed={completed} onReset={resetLab} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-6">
          <div className="glass-card p-5">
            <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
              <UserRound size={16} className="text-cyber-green" /> Active session
            </h2>
            <div className="flex items-center justify-between rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2 font-mono text-xs">
              <span className="text-muted-foreground">session.user</span>
              <span className="text-foreground">{SESSION_USER}</span>
            </div>
            <div className="mt-2 flex items-center justify-between rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2 font-mono text-xs">
              <span className="text-muted-foreground">session.owns</span>
              <span className="text-foreground">invoice 1001</span>
            </div>
          </div>

          <div className="glass-card p-5">
            <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
              <FileText size={16} className="text-cyber-green" /> Request an invoice
            </h2>

            <label htmlFor="idor-id" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              GET /api/invoices/&#123;id&#125;
            </label>
            <div className="flex gap-2">
              <input
                id="idor-id"
                value={invoiceId}
                onChange={(event) => setInvoiceId(event.target.value)}
                inputMode="numeric"
                className="input-cyber flex-1 p-2.5 font-mono text-xs"
              />
              <button type="button" onClick={handleRequest} className="btn-cyber btn-secondary px-4 text-xs text-cyber-green">
                Send
              </button>
            </div>

            <div className="mt-3 flex flex-wrap gap-1.5">
              {INVOICES.map((invoice) => (
                <button
                  key={invoice.id}
                  type="button"
                  onClick={() => setInvoiceId(String(invoice.id))}
                  className="rounded-md border border-border bg-[color:var(--panel-subtle)] px-2 py-1 font-mono text-xs text-muted-foreground transition-colors hover:border-border-bright hover:text-foreground"
                >
                  {invoice.id}
                </button>
              ))}
            </div>

            <div className="mt-4 space-y-3 border-t border-border pt-4">
              <div className="flex items-start gap-3">
                <button
                  type="button"
                  role="switch"
                  aria-checked={enforceOwnership}
                  aria-label="Ownership check"
                  onClick={() => setEnforceOwnership((current) => !current)}
                  className={`mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                    enforceOwnership ? 'border-status-pass/40 bg-status-pass/30' : 'border-status-fail/40 bg-status-fail/30'
                  }`}
                >
                  <span
                    className={`h-3.5 w-3.5 rounded-full bg-foreground transition-transform ${
                      enforceOwnership ? 'translate-x-[18px]' : 'translate-x-[3px]'
                    }`}
                  />
                </button>
                <div className="text-xs">
                  <span className="block font-semibold text-foreground">Ownership check</span>
                  <span className="text-muted-foreground">
                    {enforceOwnership
                      ? 'Handler compares invoice.owner with session.user before returning the record.'
                      : 'Handler returns whatever row matches the id from the URL.'}
                  </span>
                </div>
              </div>
            </div>
          </div>

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Code size={16} className="text-cyber-green" /> Handler under test
            </h2>
            <pre className="overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
{enforceOwnership
  ? `app.get('/api/invoices/:id', async (req, res) => {
  const invoice = await db.invoice.findById(req.params.id);
  if (!invoice) return res.status(404).json({ error: 'not found' });

  // Authorization is a separate decision from lookup.
  if (invoice.owner !== req.session.user) {
    return res.status(403).json({ error: 'forbidden' });
  }

  return res.json(invoice);
});`
  : `app.get('/api/invoices/:id', async (req, res) => {
  const invoice = await db.invoice.findById(req.params.id);
  if (!invoice) return res.status(404).json({ error: 'not found' });

  // Unsafe: the id from the URL is treated as proof of access.
  return res.json(invoice);
});`}
            </pre>
          </div>
        </div>

        <div className="space-y-4 lg:col-span-6">
          <div className="glass-card p-5">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-foreground">Response</h2>
              {result && (
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-xs ${
                    result.status === 200
                      ? 'border-status-pass/30 bg-status-pass/10 text-status-pass'
                      : 'border-status-fail/30 bg-status-fail/10 text-status-fail'
                  }`}
                >
                  {result.status}
                </span>
              )}
            </div>

            <AnimatePresence mode="wait">
              {result ? (
                <motion.div
                  key={`${result.requestedId}:${result.status}:${enforceOwnership}`}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                  className="space-y-3"
                >
                  <pre className="min-h-[132px] overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
                    {result.body}
                  </pre>
                  <p
                    className={`text-xs leading-relaxed ${result.leaked ? 'text-status-fail' : 'text-muted-foreground'}`}
                    role="status"
                    aria-live="polite"
                  >
                    {result.leaked && <strong className="text-status-fail">Broken access control. </strong>}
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
                  Send a request to inspect the response. Try an id that belongs to another account.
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
                  <AlertTriangle size={16} /> Another account&apos;s record was returned
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Invoice {result.requestedId} belongs to a different owner. Switching the ownership check on blocks the
                  same request with 403 while keeping the legitimate read working.
                </p>
                {!completed && (
                  <button type="button" onClick={() => markComplete(LAB_ID)} className="btn-cyber btn-secondary text-xs">
                    Mark this scenario as solved
                  </button>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-status-pass">
              <Shield size={16} /> Mitigation checklist
            </h2>
            <ul className="space-y-2 border-l border-status-pass/30 pl-3 text-xs leading-relaxed text-muted-foreground">
              <li>Authorize every object read: scope the query to the session user instead of fetching then comparing.</li>
              <li>Prefer <span className="font-mono">WHERE id = ? AND owner_id = ?</span> so a foreign row never loads at all.</li>
              <li>Do not treat unguessable identifiers as authorization. UUIDs reduce enumeration, they do not grant access.</li>
              <li>Return 404 for both missing and unauthorized records so ids cannot be probed by status code.</li>
              <li>Cover nested resources too — <span className="font-mono">/users/:id/invoices/:invoiceId</span> needs both checks.</li>
            </ul>
          </div>

          <div className="glass-card flex items-start gap-3 p-4 text-xs">
            <Lock size={16} className="mt-0.5 shrink-0 text-muted-foreground" />
            <span className="text-muted-foreground">
              Authorization belongs on the server. Hiding ids in the UI or disabling buttons only changes the client; a
              crafted request still reaches the handler.
            </span>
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
