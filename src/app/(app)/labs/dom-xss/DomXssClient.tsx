'use client';

import { useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import Link from 'next/link';
import {
  AlertTriangle,
  ArrowRight,
  ChevronRight,
  Code,
  FlaskConical,
  Globe,
  RotateCcw,
  Server,
  Shield,
} from 'lucide-react';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

const LAB_ID = 'dom-xss';

type Sink = 'innerHTML' | 'textContent';

const SAMPLE_HASHES = [
  { label: 'Image onerror', hash: '#<img src=x onerror=alert(1)>' },
  { label: 'SVG onload', hash: '#<svg/onload=alert(1)>' },
  { label: 'javascript: link', hash: '#<a href="javascript:alert(1)">open</a>' },
  { label: 'Script tag (HTML5 nuance)', hash: '#<script>alert(1)</script>' },
];

function detectMarkup(value: string) {
  const executableSignals: string[] = [];
  const inertNotes: string[] = [];
  if (/\son[a-z]+\s*=/i.test(value)) executableSignals.push('inline event handler');
  if (/javascript:/i.test(value)) executableSignals.push('javascript: URL');
  if (/<iframe[\s>]/i.test(value)) executableSignals.push('inline frame');
  if (/<svg[\s>/]/i.test(value) && /\son[a-z]+\s*=/i.test(value)) {
    executableSignals.push('inline SVG handler');
  }
  if (/<script[\s>]/i.test(value)) {
    inertNotes.push('script element (blocked by HTML5 spec inside innerHTML, but dangerous in document.write or SSR)');
  }
  return { executableSignals, inertNotes };
}

interface ParsedUrl {
  origin: string;
  path: string;
  search: string;
  hash: string;
  decodedHash: string;
  error?: string;
}

function parseUrl(raw: string): ParsedUrl {
  const fallback: ParsedUrl = {
    origin: 'https://sandbox.example',
    path: '/profile',
    search: '',
    hash: '',
    decodedHash: '',
  };

  const readUrl = (candidate: string): ParsedUrl | null => {
    try {
      const url = new URL(candidate);
      const hash = url.hash.startsWith('#') ? url.hash.slice(1) : url.hash;
      let decodedHash = hash;
      try {
        decodedHash = decodeURIComponent(hash);
      } catch {
        // Malformed percent-encoding keeps the raw fragment for display.
      }
      return {
        origin: url.origin,
        path: url.pathname || '/',
        search: url.search,
        hash,
        decodedHash,
      };
    } catch {
      return null;
    }
  };

  // A pasted "host/path#fragment" has no scheme; assume https rather than
  // discarding the fragment the analyst pasted.
  const parsed =
    readUrl(raw.trim()) ??
    readUrl(`https://${raw.trim().replace(/^\/+/, '')}`);

  return parsed ?? { ...fallback, error: 'Not a valid absolute URL — using the sandbox default.' };
}

export default function DomXssClient() {
  const { completed, markComplete } = useLabProgress(LAB_ID);
  const [rawUrl, setRawUrl] = useState('https://sandbox.example/profile#guest');
  const [sink, setSink] = useState<Sink>('innerHTML');
  const [triggeredVulnerable, setTriggeredVulnerable] = useState(false);

  const parsed = useMemo(() => parseUrl(rawUrl), [rawUrl]);
  const { executableSignals, inertNotes } = useMemo(() => detectMarkup(parsed.decodedHash), [parsed.decodedHash]);
  const signals = executableSignals;
  const vulnerable = sink === 'innerHTML' && signals.length > 0;

  const handleSelectSink = (nextSink: Sink) => {
    setSink(nextSink);
    if (nextSink === 'textContent' && (triggeredVulnerable || signals.length > 0)) {
      markComplete(LAB_ID);
    }
  };

  const setHash = (hash: string) => {
    const base = rawUrl.split('#')[0] || 'https://sandbox.example/profile';
    setRawUrl(`${base}${hash}`);
    if (sink === 'innerHTML' && detectMarkup(decodeURIComponent(hash.slice(1))).executableSignals.length > 0) {
      setTriggeredVulnerable(true);
    }
  };

  const resetLab = () => {
    setRawUrl('https://sandbox.example/profile#guest');
    setSink('innerHTML');
    setTriggeredVulnerable(false);
  };

  return (
    <div className="page-shell-tight max-w-6xl space-y-6">
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Link href="/labs" className="hover:text-foreground">Labs</Link>
        <ChevronRight size={12} />
        <span className="text-foreground">DOM XSS Lab</span>
      </div>

      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="flex items-center gap-3 text-2xl font-bold">
          <FlaskConical className="text-cyber-purple" size={24} />
          DOM-based XSS Lab
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          The payload never reaches the server: it travels from a client-side source into a dangerous sink inside the
          page itself. Trace the path, then swap the sink for a safe DOM API.
        </p>
      </motion.div>

      <div className="glass-card flex items-start gap-3 border-status-warn/20 p-4 text-xs" role="note">
        <AlertTriangle size={16} className="mt-0.5 shrink-0 text-cyber-amber" />
        <span className="text-muted-foreground">
          <strong className="text-cyber-amber">Simulation only.</strong> The fragment is parsed and classified here.
          Nothing is written into the live document, so no handler can run in this page.
        </span>
      </div>

      <LabCompleteBanner completed={completed} onReset={resetLab} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-7">
          <div className="glass-card p-5">
            <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Globe size={16} className="text-cyber-purple" /> Address bar
            </h2>

            <label htmlFor="dom-url" className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Full URL (fragment is the source)
            </label>
            <input
              id="dom-url"
              value={rawUrl}
              onChange={(event) => setRawUrl(event.target.value)}
              spellCheck={false}
              className="input-cyber p-3 font-mono text-xs"
            />
            {parsed.error && <p className="mt-1.5 text-xs text-cyber-amber">{parsed.error}</p>}

            <div className="mt-3 flex flex-wrap gap-1.5">
              {SAMPLE_HASHES.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  onClick={() => setHash(sample.hash)}
                  className="rounded-md border border-border bg-[color:var(--panel-subtle)] px-2 py-1 font-mono text-xs text-muted-foreground transition-colors hover:border-border-bright hover:text-foreground"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <div className="mt-4 space-y-2 rounded-lg border border-border bg-background p-3 font-mono text-xs">
              <div className="flex justify-between gap-3">
                <span className="text-muted-foreground">origin</span>
                <span className="truncate text-foreground">{parsed.origin}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted-foreground">path</span>
                <span className="truncate text-foreground">{parsed.path}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted-foreground">search</span>
                <span className="truncate text-foreground">{parsed.search || '(empty)'}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted-foreground">hash</span>
                <span className="truncate text-cyber-purple">{parsed.hash || '(empty)'}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted-foreground">decodeURIComponent(hash)</span>
                <span className="truncate text-cyber-purple">{parsed.decodedHash || '(empty)'}</span>
              </div>
            </div>
          </div>

          <div className="glass-card p-5">
            <h2 className="mb-4 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Code size={16} className="text-cyber-purple" /> Sink selection
            </h2>
            <div className="flex rounded-lg border border-border p-1">
              <button
                type="button"
                onClick={() => handleSelectSink('innerHTML')}
                className={`flex-1 rounded-md px-2 py-1.5 font-mono text-xs font-semibold transition-colors ${
                  sink === 'innerHTML' ? 'bg-status-fail/15 text-status-fail' : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                innerHTML
              </button>
              <button
                type="button"
                onClick={() => handleSelectSink('textContent')}
                className={`flex-1 rounded-md px-2 py-1.5 font-mono text-xs font-semibold transition-colors ${
                  sink === 'textContent' ? 'bg-status-pass/15 text-status-pass' : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                textContent
              </button>
            </div>

            <pre className="mt-3 overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-muted-foreground">
{sink === 'innerHTML'
  ? `// Vulnerable: the fragment is parsed as HTML
const source = location.hash.slice(1);
document.getElementById('greeting').innerHTML = decodeURIComponent(source);`
  : `// Safe: the fragment becomes inert text
const source = location.hash.slice(1);
document.getElementById('greeting').textContent = decodeURIComponent(source);`}
            </pre>

            <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
              {sink === 'innerHTML'
                ? 'innerHTML runs the HTML parser. Any element or attribute in the string becomes real markup, including event handlers.'
                : 'textContent assigns a text node. Angle brackets and quotes stay literal characters, so nothing is parsed.'}
            </p>
          </div>
        </div>

        <div className="space-y-4 lg:col-span-5">
          <div className="glass-card p-5">
            <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-foreground">
              <Server size={16} className="text-cyber-cyan" /> What the server received
            </h2>
            <div className="rounded-lg border border-border bg-background p-3 font-mono text-xs">
              <div className="text-status-pass">GET {parsed.path}{parsed.search} HTTP/1.1</div>
              <div className="text-muted-foreground">Host: {parsed.origin.replace(/^https?:\/\//, '')}</div>
              <div className="mt-2 text-muted-foreground"># fragment is never transmitted</div>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
              Fragments stay in the browser, so server-side filters, WAF rules, and access logs never observe the
              payload. Any defense has to live in the client code that reads the fragment.
            </p>
          </div>

          <div className="glass-card p-5">
            <h2 className="mb-3 text-sm font-semibold text-foreground">Source → sink flow</h2>
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2">
                <span className="text-muted-foreground">source</span>
                <span className="font-mono text-cyber-purple">location.hash</span>
              </div>
              <div className="flex justify-center text-muted-foreground">
                <ArrowRight size={14} className="rotate-90" />
              </div>
              <div className="flex items-center justify-between rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2">
                <span className="text-muted-foreground">transform</span>
                <span className="font-mono text-foreground">decodeURIComponent</span>
              </div>
              <div className="flex justify-center text-muted-foreground">
                <ArrowRight size={14} className="rotate-90" />
              </div>
              <div
                className={`flex items-center justify-between rounded-lg border px-3 py-2 ${
                  sink === 'innerHTML' ? 'border-status-fail/30 bg-status-fail/10' : 'border-status-pass/30 bg-status-pass/10'
                }`}
              >
                <span className="text-muted-foreground">sink</span>
                <span className={`font-mono ${sink === 'innerHTML' ? 'text-status-fail' : 'text-status-pass'}`}>{sink}</span>
              </div>
            </div>

            <div className="mt-3 rounded-lg border border-border bg-background p-3 font-mono text-xs">
              <span className="text-muted-foreground">executable signals: </span>
              <span className={signals.length ? 'text-status-fail' : 'text-status-pass'}>
                {signals.length ? signals.join(', ') : 'none detected'}
              </span>
              {inertNotes.length > 0 && (
                <p className="mt-2 font-sans text-xs text-cyber-amber">
                  Note: {inertNotes.join('; ')}. Try an event handler such as <code className="font-mono">#&lt;img src=x onerror=alert(1)&gt;</code> to execute via <code className="font-mono">innerHTML</code>.
                </p>
              )}
            </div>
          </div>

          <AnimatePresence>
            {vulnerable && (
              <motion.div
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0 }}
                className="glass-card space-y-2 border-status-fail/25 p-5"
                role="status"
                aria-live="polite"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-status-fail">
                  <AlertTriangle size={16} /> DOM sink reached with active markup
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  A fragment carrying <span className="font-mono">{signals.join(' / ')}</span> reaches an HTML-parsing
                  sink. Switch the sink to <span className="font-mono">textContent</span> to break the chain without
                  touching the payload.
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
              <li>Prefer text nodes: <span className="font-mono">textContent</span> instead of <span className="font-mono">innerHTML</span>, and never assign untrusted strings to it.</li>
              <li>When markup is required, sanitize with an allowlist library and keep the trusted sink list explicit.</li>
              <li>Validate against a format whitelist — an expected slug or numeric id is not free-form markup.</li>
              <li>Enable Trusted Types so DOM sinks reject plain strings at runtime.</li>
              <li>Add a CSP without <span className="font-mono">unsafe-inline</span> to block injected handlers even if a sink is missed.</li>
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
