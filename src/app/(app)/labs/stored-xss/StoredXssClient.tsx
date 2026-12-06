'use client';

import { useMemo, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Link from 'next/link';
import {
  AlertTriangle,
  ChevronRight,
  Code,
  Database,
  FlaskConical,
  Play,
  RotateCcw,
  Shield,
  Trash2,
  Users,
} from 'lucide-react';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

interface GuestbookEntry {
  id: number;
  author: string;
  body: string;
  /** Simulates the moment the record was written to storage. */
  storedAt: string;
}

const LAB_ID = 'stored-xss';

const SEED_ENTRIES: GuestbookEntry[] = [
  { id: 1, author: 'mira', body: 'Great write-up, thanks for sharing!', storedAt: '09:12' },
  { id: 2, author: 'devon', body: 'Bookmarked for the mitigation section.', storedAt: '09:40' },
];

const SAMPLE_PAYLOADS = [
  { label: 'Script tag', payload: '<script>alert(document.cookie)</script>' },
  { label: 'Image onerror', payload: '<img src=x onerror=alert(document.cookie)>' },
  { label: 'SVG onload', payload: '<svg onload=alert(document.cookie)>' },
];

/** Payload shapes that a browser would treat as active markup. */
function detectMarkup(body: string) {
  const signals: string[] = [];
  if (/<script[\s>]/i.test(body)) signals.push('script element');
  if (/\son[a-z]+\s*=/i.test(body)) signals.push('inline event handler');
  if (/<svg[\s>]/i.test(body)) signals.push('inline SVG');
  if (/<iframe[\s>]/i.test(body)) signals.push('inline frame');
  if (/javascript:/i.test(body)) signals.push('javascript: URL');
  return signals;
}

function escapeHtml(value: string) {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export default function StoredXssClient() {
  const { completed, markComplete } = useLabProgress(LAB_ID);
  const [entries, setEntries] = useState<GuestbookEntry[]>(SEED_ENTRIES);
  const [author, setAuthor] = useState('attacker');
  const [body, setBody] = useState('');
  const [encodeOutput, setEncodeOutput] = useState(false);
  const [visits, setVisits] = useState(1);
  const [lastStored, setLastStored] = useState<GuestbookEntry | null>(null);
  // Date.now() collides when two comments land in the same millisecond, which
  // would duplicate the React key. A counter is monotonic.
  const nextEntryId = useRef(SEED_ENTRIES.length + 1);

  const persistedPayloads = useMemo(
    () =>
      entries
        .map((entry) => ({ entry, signals: detectMarkup(entry.body) }))
        .filter((item) => item.signals.length > 0),
    [entries],
  );

  const vulnerableRender = !encodeOutput && persistedPayloads.length > 0;

  const handleSubmit = () => {
    const trimmed = body.trim();
    if (!trimmed) return;
    const entry: GuestbookEntry = {
      id: nextEntryId.current++,
      author: author.trim() || 'anonymous',
      body: trimmed,
      storedAt: new Date().toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
    };
    setEntries((current) => [...current, entry]);
    setLastStored(entry);
    setBody('');
  };

  /** Simulates a fresh visitor loading the page from stored records. */
  const simulateVisit = () => {
    setVisits((current) => current + 1);
    if (vulnerableRender) markComplete(LAB_ID);
  };

  const resetLab = () => {
    setEntries(SEED_ENTRIES);
    setBody('');
    setAuthor('attacker');
    setEncodeOutput(false);
    setVisits(1);
    setLastStored(null);
  };

  return (
    <div className="page-shell-tight max-w-6xl space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/labs" className="hover:text-foreground">Labs</Link>
        <ChevronRight size={12} />
        <span className="text-foreground">Stored XSS Lab</span>
      </div>

      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="flex items-center gap-3 text-2xl font-bold">
          <FlaskConical className="text-cyber-blue" size={24} />
          Stored XSS Lab
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          A payload written once into storage keeps firing for every later visitor. This sandbox never executes
          scripts; it classifies stored markup so you can compare unsafe rendering with output encoding.
        </p>
      </motion.div>

      <div className="glass-card flex items-start gap-3 border-status-warn/20 p-4 text-xs" role="note">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-cyber-amber" />
        <span className="text-muted-foreground">
          <strong className="text-cyber-amber">Simulation only.</strong> Entries stay in this tab&apos;s memory and are
          never sent to a server. No script is executed, and no cookie is read.
        </span>
      </div>

      <LabCompleteBanner completed={completed} onReset={resetLab} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-5">
          <div className="glass-card p-5">
            <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Code size={16} className="text-cyber-blue" /> Post to the guestbook
            </h2>

            <form
              onSubmit={(event) => {
                event.preventDefault();
                handleSubmit();
              }}
              className="space-y-3"
            >
              <div>
                <label htmlFor="stored-author" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Display name
                </label>
                <input
                  id="stored-author"
                  value={author}
                  onChange={(event) => setAuthor(event.target.value)}
                  className="input-cyber p-2.5 font-mono text-xs"
                />
              </div>

              <div>
                <label htmlFor="stored-body" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Comment
                </label>
                <textarea
                  id="stored-body"
                  value={body}
                  onChange={(event) => setBody(event.target.value)}
                  rows={3}
                  placeholder="Write something the guestbook will store..."
                  className="input-cyber p-3 font-mono text-xs"
                />
              </div>

              <button type="submit" className="btn-cyber btn-secondary w-full text-sm text-cyber-blue">
                <Database size={14} /> Store comment
              </button>

              <div className="space-y-1.5 pt-1">
                <span className="block text-xs font-semibold uppercase tracking-wider text-muted-foreground">Training payloads</span>
                <div className="flex flex-wrap gap-1.5">
                  {SAMPLE_PAYLOADS.map((sample) => (
                    <button
                      key={sample.label}
                      type="button"
                      onClick={() => setBody(sample.payload)}
                      className="rounded-md border border-border bg-[color:var(--panel-subtle)] px-2 py-1 font-mono text-xs text-muted-foreground transition-colors hover:border-border-bright hover:text-foreground"
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>
              </div>
            </form>
          </div>

          <div className="glass-card space-y-3 p-5">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Shield size={16} className="text-status-pass" /> Render policy
            </h2>
            <div className="flex rounded-lg border border-border p-1">
              <button
                type="button"
                onClick={() => setEncodeOutput(false)}
                className={`flex-1 rounded-md px-2 py-1.5 text-xs font-semibold transition-colors ${
                  !encodeOutput ? 'bg-status-fail/15 text-status-fail' : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                Raw HTML render
              </button>
              <button
                type="button"
                onClick={() => setEncodeOutput(true)}
                className={`flex-1 rounded-md px-2 py-1.5 text-xs font-semibold transition-colors ${
                  encodeOutput ? 'bg-status-pass/15 text-status-pass' : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                Encoded render
              </button>
            </div>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {encodeOutput
                ? 'Every stored record is escaped at render time, so markup stays literal text for all visitors.'
                : 'Stored records are written straight into the page, so any markup captured at write time becomes active markup at read time.'}
            </p>
            <button type="button" onClick={simulateVisit} className="btn-cyber btn-ghost w-full text-xs">
              <Users size={14} /> Simulate a new visitor
            </button>
            <div className="flex items-center justify-between rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2 font-mono text-xs">
              <span className="text-muted-foreground">visitor_count</span>
              <span className="text-foreground">{visits}</span>
            </div>
          </div>
        </div>

        <div className="space-y-4 lg:col-span-7">
          <div className="glass-card p-5">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-foreground">Guestbook (read from storage)</h2>
              <span className="font-mono text-xs text-muted-foreground">{entries.length} records</span>
            </div>

            <div className="space-y-2.5">
              {entries.map((entry) => {
                const signals = detectMarkup(entry.body);
                const active = signals.length > 0 && !encodeOutput;
                return (
                  <div
                    key={entry.id}
                    className={`rounded-lg border p-3 ${
                      active ? 'border-status-fail/30 bg-status-fail/5' : 'border-border bg-[color:var(--panel-subtle)]'
                    }`}
                  >
                    <div className="mb-1.5 flex items-center justify-between text-xs">
                      <span className="font-semibold text-foreground">{entry.author}</span>
                      <span className="font-mono text-muted-foreground">{entry.storedAt}</span>
                    </div>
                    <p className="break-words font-mono text-xs text-muted-foreground">
                      {encodeOutput ? escapeHtml(entry.body) : entry.body}
                    </p>
                    {encodeOutput && signals.length > 0 && (
                      <p className="mt-1.5 text-[11px] text-status-pass">
                        HTML-escaped source (rendered safely as literal text in the browser)
                      </p>
                    )}
                    {active && (
                      <p className="mt-2 flex items-center gap-1.5 text-xs text-status-fail">
                        <AlertTriangle size={12} />
                        Active markup detected: {signals.join(', ')}
                      </p>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="mt-4 flex items-center justify-between border-t border-border pt-3">
              <span className="text-xs text-muted-foreground">
                {persistedPayloads.length} stored record{persistedPayloads.length === 1 ? '' : 's'} contain markup
              </span>
              <button
                type="button"
                onClick={() => setEntries(SEED_ENTRIES)}
                className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                <Trash2 size={12} /> Clear stored records
              </button>
            </div>
          </div>

          <AnimatePresence>
            {vulnerableRender && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="glass-card space-y-2 border-status-fail/25 p-5"
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-status-fail">
                  <AlertTriangle size={16} /> Stored payload is live for every visitor
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  The record was written once, but it is interpreted on every read. Patching the input field does not
                  clean rows already in the database — that is why stored XSS needs encoding at the render sink
                  <span className="font-mono"> plus </span>a data migration to neutralize historical rows.
                </p>
                {!completed && (
                  <button
                    type="button"
                    onClick={() => markComplete(LAB_ID)}
                    className="btn-cyber btn-secondary text-xs"
                  >
                    <Play size={12} fill="currentColor" /> Mark this scenario as solved
                  </button>
                )}
              </motion.div>
            )}
          </AnimatePresence>

          {lastStored && (
            <div className="glass-card p-5">
              <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
                <Code size={16} className="text-cyber-blue" /> What changed on the server
              </h2>
              <pre className="overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
{`-- Written once, never re-validated
INSERT INTO guestbook (author, body) VALUES ('${lastStored.author}', '${lastStored.body.replace(/'/g, "''")}');

-- Safe read path: encode at the sink, not at the source
render(escapeHtml(row.body));`}
              </pre>
            </div>
          )}

          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-status-pass">
              <Shield size={16} /> Mitigation checklist
            </h2>
            <ul className="space-y-2 border-l border-status-pass/30 pl-3 text-xs leading-relaxed text-muted-foreground">
              <li>Encode on output with a context-aware encoder — HTML body, attribute, URL, and JavaScript contexts all differ.</li>
              <li>Sanitize rich text with an allowlist library at write time, and keep encoding at read time as defense in depth.</li>
              <li>Add a Content-Security-Policy that forbids inline script so an injected handler cannot run.</li>
              <li>Mark session cookies HttpOnly and SameSite=Lax so a successful injection cannot read credentials.</li>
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
