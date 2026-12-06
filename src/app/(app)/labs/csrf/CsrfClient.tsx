'use client';

import { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { FlaskConical, ArrowLeft, Shield, AlertTriangle, Code, DollarSign, Send, CheckCircle2 } from 'lucide-react';
import Link from 'next/link';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

const LAB_ID = 'csrf';

/**
 * Explicit locale so the server and the browser produce identical markup.
 *
 * A bare `toLocaleString()` formats with the runtime's default locale, which is
 * not the same on the Node server as in the visitor's browser. That mismatch
 * made React discard and re-render this tree on hydration (React error #418).
 * The rest of the lab hardcodes en-US amounts such as `$5,000`, so pin en-US.
 */
const amountFormat = new Intl.NumberFormat('en-US');

export default function CSRFLab() {
  const [balance, setBalance] = useState(5000);
  const [activeTab, setActiveTab] = useState<'interactive' | 'vulnerable' | 'secure'>('interactive');
  const [history, setHistory] = useState<string[]>(['Initial balance credited: $5,000']);
  const [csrfProtection, setCsrfProtection] = useState(false);
  const [csrfOutcome, setCsrfOutcome] = useState<'idle' | 'exploited' | 'blocked' | 'empty'>('idle');
  const [lastDrainedAmount, setLastDrainedAmount] = useState(0);
  const [maliciousActionTriggered, setMaliciousActionTriggered] = useState(false);
  const { completed, markComplete } = useLabProgress(LAB_ID);
  const exploitTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const balanceRef = useRef(balance);
  const protectionRef = useRef(csrfProtection);

  useEffect(() => {
    balanceRef.current = balance;
  }, [balance]);

  useEffect(() => {
    protectionRef.current = csrfProtection;
  }, [csrfProtection]);

  // Clear the pending simulation so an unmount cannot apply a stale transfer.
  useEffect(
    () => () => {
      if (exploitTimer.current) clearTimeout(exploitTimer.current);
    },
    [],
  );

  const handleManualTransfer = (amount: number, recipient: string) => {
    if (balance >= amount) {
      setBalance((prev) => prev - amount);
      setHistory((prev) => [`Transferred $${amountFormat.format(amount)} to ${recipient} (authorized)`, ...prev]);
    }
  };

  // Simulate CSRF risk in this local-only training screen.
  const triggerCSRFExploit = () => {
    if (maliciousActionTriggered) return;
    setMaliciousActionTriggered(true);
    setCsrfOutcome('idle');
    exploitTimer.current = setTimeout(() => {
      exploitTimer.current = null;
      setMaliciousActionTriggered(false);

      if (protectionRef.current) {
        setHistory((prev) => [
          'BLOCKED (403): Cross-site transfer rejected — missing anti-CSRF token & SameSite=Strict cookie withheld.',
          ...prev,
        ]);
        setCsrfOutcome('blocked');
        return;
      }

      const currentBalance = balanceRef.current;
      if (currentBalance <= 0) {
        setHistory((prev) => [
          'INFO: Forged request reached the endpoint, but account balance is already $0. Reset scenario to refill.',
          ...prev,
        ]);
        setCsrfOutcome('empty');
        return;
      }

      const drained = Math.min(4500, currentBalance);
      setBalance((prev) => Math.max(0, prev - drained));
      setLastDrainedAmount(drained);
      setHistory((prev) => [
        `CRITICAL: Unauthorized training transfer of $${amountFormat.format(drained)} in CSRF simulation`,
        ...prev,
      ]);
      setCsrfOutcome('exploited');
      markComplete(LAB_ID);
    }, 900);
  };

  const resetLab = () => {
    if (exploitTimer.current) {
      clearTimeout(exploitTimer.current);
      exploitTimer.current = null;
    }
    setBalance(5000);
    setHistory(['Initial balance credited: $5,000']);
    setCsrfOutcome('idle');
    setLastDrainedAmount(0);
    setMaliciousActionTriggered(false);
  };

  return (
    <div className="page-shell-tight max-w-5xl space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <Link href="/labs" className="btn-cyber btn-ghost btn-sm p-1.5 rounded-lg" title="Back to labs" aria-label="Back to labs">
          <ArrowLeft size={16} />
        </Link>
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <FlaskConical size={24} className="text-cyber-cyan" /> CSRF Concept Demo Lab
          </h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            Understand Cross-Site Request Forgery (CSRF) by seeing how a malicious site can hijack authenticated browser sessions.
          </p>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-px">
        <button
          type="button"
          onClick={() => setActiveTab('interactive')}
          className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
            activeTab === 'interactive' ? 'border-[color:var(--accent-border)] text-cyber-cyan' : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          Interactive Simulation
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('vulnerable')}
          className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
            activeTab === 'vulnerable' ? 'border-cyber-red text-cyber-red' : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          Vulnerable Concept (Standard Form)
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('secure')}
          className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
            activeTab === 'secure' ? 'border-status-pass text-status-pass' : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          CSRF Protection (Tokens)
        </button>
      </div>

      <LabCompleteBanner completed={completed} onReset={resetLab} />

      {/* Interactive Simulation Tab */}
      {activeTab === 'interactive' && (
        <div className="space-y-6">
          {/* Interactive Defense Toggle */}
          <div className="glass-card flex flex-wrap items-center justify-between gap-4 p-4">
            <div className="flex items-start gap-3">
              <button
                type="button"
                role="switch"
                aria-checked={csrfProtection}
                aria-label="CSRF Protection"
                onClick={() => {
                  setCsrfProtection((current) => !current);
                  setCsrfOutcome('idle');
                }}
                className={`mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                  csrfProtection ? 'border-status-pass/40 bg-status-pass/30' : 'border-status-fail/40 bg-status-fail/30'
                }`}
              >
                <span
                  className={`h-3.5 w-3.5 rounded-full bg-foreground transition-transform ${
                    csrfProtection ? 'translate-x-[18px]' : 'translate-x-[3px]'
                  }`}
                />
              </button>
              <div className="text-xs">
                <span className="block font-semibold text-foreground">
                  CSRF Protection (Anti-CSRF Token + SameSite=Strict)
                </span>
                <span className="text-muted-foreground">
                  {csrfProtection
                    ? 'Active: state-changing transfers require a synchronized CSRF token and reject cross-site cookies.'
                    : 'Disabled (vulnerable): transfers trust ambient session cookies alone.'}
                </span>
              </div>
            </div>
            <button type="button" onClick={resetLab} className="btn-cyber btn-ghost btn-sm text-xs">
              Reset Scenario
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            
            {/* Left Screen: Vulnerable Bank App */}
            <div className="lg:col-span-6 glass-card overflow-hidden flex flex-col justify-between min-h-[420px]">
              <div className="bg-surface px-5 py-3 border-b border-border flex items-center justify-between">
                <span className="text-xs font-semibold text-foreground uppercase tracking-wider flex items-center gap-1.5">
                  <span className="w-2 h-2 bg-status-pass rounded-full animate-pulse" />
                  SecureBank Portal (Logged In)
                </span>
                <span className="text-xs bg-muted text-muted-foreground px-2 py-0.5 rounded font-mono">JohnDoe</span>
              </div>

              <div className="p-6 space-y-6 flex-1">
                {/* Balance display */}
                <div className="p-4 bg-surface border border-border rounded-lg flex items-center justify-between">
                  <div>
                    <span className="text-xs text-muted-foreground uppercase font-mono tracking-wider">Account Balance</span>
                    <div className="text-3xl font-extrabold text-foreground flex items-center mt-0.5">
                      <DollarSign size={24} className="text-status-pass" /> {amountFormat.format(balance)}
                    </div>
                  </div>
                  <div className="text-right">
                    <span className="text-xs text-muted-foreground uppercase font-mono tracking-wider">Authentication</span>
                    <span className="block text-status-pass text-xs font-semibold mt-1">
                      {csrfProtection ? 'SameSite=Strict + CSRF Token' : 'Session Cookie Only'}
                    </span>
                  </div>
                </div>

                {/* Transfer simulator */}
                <div className="space-y-3">
                  <span className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">Quick Transfer</span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => handleManualTransfer(500, 'Sister (Family)')}
                      disabled={balance < 500 || maliciousActionTriggered}
                      className="flex-1 bg-surface-hover hover:bg-muted border border-border rounded-lg py-2 text-xs font-semibold text-foreground transition-colors flex items-center justify-center gap-1 disabled:opacity-50"
                    >
                      <Send size={12} /> Transfer $500
                    </button>
                    <button
                      type="button"
                      onClick={() => handleManualTransfer(100, 'Utility Company')}
                      disabled={balance < 100 || maliciousActionTriggered}
                      className="flex-1 bg-surface-hover hover:bg-muted border border-border rounded-lg py-2 text-xs font-semibold text-foreground transition-colors flex items-center justify-center gap-1 disabled:opacity-50"
                    >
                      <Send size={12} /> Pay Bill $100
                    </button>
                  </div>
                </div>

                {/* Account history */}
                <div className="space-y-2">
                  <span className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">Activity History</span>
                  <div className="bg-surface border border-border rounded-lg p-3 max-h-28 overflow-y-auto font-mono text-xs divide-y divide-border">
                    {history.map((log, idx) => (
                      <div
                        key={idx}
                        className={`py-1 ${
                          log.startsWith('CRITICAL')
                            ? 'text-status-fail font-semibold'
                            : log.startsWith('BLOCKED')
                              ? 'text-status-pass font-semibold'
                              : 'text-muted-foreground'
                        }`}
                      >
                        {log}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* Right Screen: External training page */}
            <div className="lg:col-span-6 glass-card overflow-hidden flex flex-col justify-between min-h-[420px]">
              <div className="bg-status-fail/10 px-5 py-3 border-b border-border flex items-center justify-between">
                <span className="text-xs font-semibold text-status-fail uppercase tracking-wider flex items-center gap-1.5">
                  <Shield size={12} /> External Training Page
                </span>
                <span className="text-xs text-muted-foreground font-mono">sandbox.example/blog</span>
              </div>

              <div className="p-6 space-y-5 flex-1 flex flex-col justify-between">
                <div className="space-y-3">
                  <div className="w-12 h-12 bg-status-fail/10 rounded-full flex items-center justify-center border border-status-fail/20 text-status-fail mb-2">
                    <AlertTriangle size={20} />
                  </div>
                  <h3 className="text-md font-semibold text-foreground">Win Free Cash Rewards &amp; Cat Pictures!</h3>
                  <p className="text-xs text-muted-foreground leading-relaxed">
                    Welcome to the cutest kitten blog! We are giving away $1,000 cash prizes to visitors today. Click the button below to see the cutest cat pictures and claim your reward instantly.
                  </p>
                </div>

                <div className="space-y-3">
                  {maliciousActionTriggered ? (
                    <div className="p-3 bg-status-fail/10 border border-status-fail/20 text-status-fail text-xs rounded-lg flex gap-2">
                      <div className="w-3.5 h-3.5 border-2 border-status-fail border-t-transparent rounded-full animate-spin shrink-0 mt-0.5" />
                      <div>
                        <strong>Running simulation:</strong> Emulating a hidden state-changing request inside the local lab...
                      </div>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={triggerCSRFExploit}
                      className="btn-cyber btn-danger w-full text-xs"
                    >
                      Click here to claim $1,000 Prize &amp; Cats!
                    </button>
                  )}

                  <div className="p-3 bg-surface border border-border rounded-lg text-xs text-muted-foreground">
                    <strong>Defensive Insight:</strong> When JohnDoe clicks this button, a vulnerable app relies only on ambient cookies. Toggle CSRF Protection above to verify how a synchronizer token and SameSite=Strict block the forged request.
                  </div>
                </div>
              </div>
            </div>

          </div>

          {/* CSRF simulation results */}
          <AnimatePresence mode="wait">
            {csrfOutcome === 'exploited' && (
              <motion.div
                key="exploited"
                initial={{ scale: 0.95, opacity: 0, y: 10 }}
                animate={{ scale: 1, opacity: 1, y: 0 }}
                exit={{ scale: 0.95, opacity: 0 }}
                className="bg-status-fail/10 border border-status-fail/25 p-5 rounded-xl flex items-start gap-4"
                role="status"
                aria-live="polite"
              >
                <AlertTriangle size={24} className="text-cyber-red shrink-0 mt-1" />
                <div className="space-y-2 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <strong className="text-sm font-semibold text-status-fail">
                      CSRF Simulation Triggered (${amountFormat.format(lastDrainedAmount)} transferred)
                    </strong>
                    <button type="button" onClick={resetLab} className="text-xs text-muted-foreground hover:text-foreground underline font-mono">
                      Reset Scenario
                    </button>
                  </div>
                  <p className="text-xs text-muted-foreground leading-relaxed">
                    Because JohnDoe was authenticated and CSRF protection was disabled, the browser automatically included the session cookie with the cross-site request. Toggle CSRF Protection ON above and retry to see the defense block it with HTTP 403.
                  </p>
                </div>
              </motion.div>
            )}
            {csrfOutcome === 'blocked' && (
              <motion.div
                key="blocked"
                initial={{ scale: 0.95, opacity: 0, y: 10 }}
                animate={{ scale: 1, opacity: 1, y: 0 }}
                exit={{ scale: 0.95, opacity: 0 }}
                className="bg-status-pass/10 border border-status-pass/25 p-5 rounded-xl flex items-start gap-4"
                role="status"
                aria-live="polite"
              >
                <CheckCircle2 size={24} className="text-status-pass shrink-0 mt-1" />
                <div className="space-y-2 flex-1">
                  <strong className="text-sm font-semibold text-status-pass">
                    403 Forbidden — Forged Request Blocked
                  </strong>
                  <p className="text-xs text-muted-foreground leading-relaxed">
                    The external page cannot read the user&apos;s per-session anti-CSRF token (protected by Same-Origin Policy), and the browser withheld the SameSite=Strict session cookie. JohnDoe&apos;s balance of ${amountFormat.format(balance)} remained untouched.
                  </p>
                </div>
              </motion.div>
            )}
            {csrfOutcome === 'empty' && (
              <motion.div
                key="empty"
                initial={{ scale: 0.95, opacity: 0, y: 10 }}
                animate={{ scale: 1, opacity: 1, y: 0 }}
                exit={{ scale: 0.95, opacity: 0 }}
                className="bg-status-warn/10 border border-status-warn/25 p-4 rounded-xl flex items-center justify-between gap-4 text-xs"
                role="status"
                aria-live="polite"
              >
                <span className="text-muted-foreground">Account balance is already $0. Reset the scenario to refill the simulated balance.</span>
                <button type="button" onClick={resetLab} className="btn-cyber btn-ghost btn-sm text-xs">Reset Scenario</button>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      )}

      {/* Vulnerable Form Tab */}
      {activeTab === 'vulnerable' && (
        <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Code size={18} className="text-cyber-red" />
            <h2 className="text-sm font-semibold text-status-fail">Vulnerable Transfer Endpoint (Direct GET/POST)</h2>
          </div>
          <p className="text-xs text-muted-foreground">
            A site is vulnerable to CSRF when endpoints that mutate data (like transferring money, changing passwords) can be requested strictly with browser cookies and do not require additional custom values.
          </p>
          <pre className="p-4 bg-background border border-border rounded-lg font-mono text-xs text-status-fail overflow-x-auto">
{`<!-- Unsafe pattern shown for local training only -->
<form id="trainingForm" action="/api/state-changing-action" method="POST">
  <input type="hidden" name="amount" value="[training amount]" />
  <input type="hidden" name="recipient" value="[training recipient]" />
</form>

<script>
  // Unsafe: state changes rely only on ambient cookies.
  document.getElementById('trainingForm').submit();
</script>`}
          </pre>
        </div>
      )}

      {/* Secure Fix (Tokens) Tab */}
      {activeTab === 'secure' && (
        <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Code size={18} className="text-status-pass" />
            <h2 className="text-sm font-semibold text-status-pass">CSRF Protection (Anti-CSRF Tokens)</h2>
          </div>
          <p className="text-xs text-muted-foreground">
            Secure your endpoints by implementing <strong className="text-foreground">Anti-CSRF Tokens</strong> (Synchronizer Tokens) or using strict cookies attributes like <strong className="text-foreground">SameSite=Strict</strong> or <strong className="text-foreground">SameSite=Lax</strong>.
          </p>
          <pre className="p-4 bg-background border border-border rounded-lg font-mono text-xs text-status-pass overflow-x-auto">
{`// Secured Database transfer endpoint with token validation
app.post('/api/transfer', (req, res) => {
  const { amount, recipient, csrfToken } = req.body;
  const sessionToken = req.session.csrfToken;

  // SECURE VALIDATION: Compare request token with session token
  if (!csrfToken || csrfToken !== sessionToken) {
    return res.status(403).send('CSRF validation failed! Request blocked.');
  }

  // Execute transfer safely
  db.executeTransfer(amount, recipient);
  res.json({ success: true });
});`}
          </pre>
        </div>
      )}
    </div>
  );
}
