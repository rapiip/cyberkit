'use client';

import { useState } from 'react';
import { motion } from 'framer-motion';
import { FlaskConical, ArrowLeft, Shield, AlertCircle, CheckCircle, Code } from 'lucide-react';
import Link from 'next/link';
import { LabCompleteBanner, useLabProgress } from '@/components/labs/LabProgress';

const LAB_ID = 'auth-bypass';

export default function AuthBypassLab() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [activeTab, setActiveTab] = useState<'interactive' | 'vulnerable' | 'secure'>('interactive');
  const [loginStatus, setLoginStatus] = useState<'idle' | 'success' | 'failed'>('idle');
  const { completed, markComplete } = useLabProgress(LAB_ID);

  /**
   * Single source of truth for the simulated injection: the login handler, the
   * query visualizer, and the password-field disable all read from here so they
   * can never disagree about whether a payload fired.
   */
  const isInjectionPayload = (value: string) => {
    const normalized = value.trim().toLowerCase();
    if (!normalized) return false;
    return (
      normalized.includes("'--") ||
      normalized.includes("' --") ||
      normalized.includes("' or '") ||
      normalized.includes("' or 1=1") ||
      normalized.includes("' or '1'='1")
    );
  };

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    if (isInjectionPayload(username)) {
      markComplete(LAB_ID);
      setLoginStatus('success');
      return;
    }
    if (username === 'admin' && password === 'admin123') {
      setLoginStatus('success');
      return;
    }
    setLoginStatus('failed');
  };

  const isBypassed = isInjectionPayload(username);

  return (
    <div className="page-shell-tight max-w-5xl space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <Link href="/labs" className="btn-cyber btn-ghost btn-sm p-1.5 rounded-lg" title="Back to labs" aria-label="Back to labs">
          <ArrowLeft size={16} />
        </Link>
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <FlaskConical size={24} className="text-cyber-cyan" /> Authentication Bypass Lab
          </h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            Learn how SQL Injection allows bypassing standard username/password authentication mechanisms.
          </p>
        </div>
      </div>

      <LabCompleteBanner completed={completed} />

      {/* Tabs */}
      <div className="flex gap-2 border-b border-border pb-px">
        <button
          onClick={() => setActiveTab('interactive')}
          className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
            activeTab === 'interactive' ? 'border-[color:var(--accent-border)] text-cyber-cyan' : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          Interactive Simulation
        </button>
        <button
          onClick={() => setActiveTab('vulnerable')}
          className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
            activeTab === 'vulnerable' ? 'border-cyber-red text-cyber-red' : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          Vulnerable Source Code
        </button>
        <button
          onClick={() => setActiveTab('secure')}
          className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
            activeTab === 'secure' ? 'border-status-pass text-status-pass' : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          Secure Code Fix
        </button>
      </div>

      {/* Interactive Simulation Tab */}
      {activeTab === 'interactive' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left panel: Login Form */}
          <div className="lg:col-span-5 glass-card p-6 space-y-6">
            <h2 className="text-md font-semibold text-foreground flex items-center gap-2">
              <Shield size={18} className="text-cyber-cyan" /> Admin Portal
            </h2>

            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label htmlFor="authbypass-username" className="block text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-2">Username</label>
                <input
                  id="authbypass-username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g., training username"
                  className="input-cyber px-4 py-2.5 text-sm font-mono"
                />
              </div>

              <div>
                <label htmlFor="authbypass-password" className="block text-xs font-semibold text-muted-foreground uppercase tracking-wider mb-2">Password</label>
                <input
                  id="authbypass-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password..."
                  className="input-cyber px-4 py-2.5 text-sm font-mono"
                  disabled={isBypassed}
                  aria-disabled={isBypassed}
                />
              </div>

              <button
                type="submit"
                className="btn-cyber btn-primary w-full text-sm"
              >
                Log In
              </button>
            </form>

            {/* Hint alert */}
            <div className="p-3 bg-surface border border-border rounded-lg space-y-1">
              <span className="text-xs font-semibold text-cyber-cyan flex items-center gap-1.5">
                💡 Target Challenge Payload
              </span>
              <p className="text-xs text-muted-foreground">
                This local simulator shows why string-concatenated queries are unsafe. Observe how the generated SQL changes, then review the prepared-statement fix below.
              </p>
            </div>
          </div>

          {/* Right panel: SQL backend query visualizer */}
          <div className="lg:col-span-7 bg-surface border border-border rounded-xl p-6 flex flex-col justify-between space-y-6">
            <div className="space-y-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Backend Database Query Analyzer</h2>
              
              <div className="p-4 bg-background border border-border rounded-lg font-mono text-sm leading-relaxed overflow-x-auto text-muted-foreground">
                <span className="text-cyber-purple">SELECT</span> * <span className="text-cyber-purple">FROM</span> users <span className="text-cyber-purple">WHERE</span> username = 
                <span className="text-status-pass"> &apos;{username || 'INPUT_USERNAME'}&apos;</span> 
                {isBypassed ? (
                  <span className="text-muted-foreground line-through"> AND password = &apos;{password || 'INPUT_PASSWORD'}&apos;</span>
                ) : (
                  <> <span className="text-cyber-purple">AND</span> password = <span className="text-status-pass">&apos;{password || 'INPUT_PASSWORD'}&apos;</span></>
                )}
                <span className="text-cyber-purple">;</span>
              </div>

              {isBypassed && (
                <div className="flex gap-2 rounded-xl border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] p-3 text-xs text-cyber-cyan">
                  <AlertCircle size={16} className="shrink-0 mt-0.5" />
                  <div>
                    <strong>Injection Triggered:</strong> The single quote closed the string parameter early, and the double dash (<code className="font-bold">--</code>) commented out the remaining password matching logic!
                  </div>
                </div>
              )}
            </div>

            {/* Login result status */}
            <div>
              {loginStatus === 'success' ? (
                <motion.div initial={{ scale: 0.95, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} className="p-4 bg-status-pass/10 border border-status-pass/20 text-status-pass rounded-lg flex items-start gap-3">
                  <CheckCircle size={20} className="shrink-0 mt-0.5" />
                  <div>
                    <strong className="text-sm font-semibold">LOGIN SUCCESSFUL!</strong>
                    <p className="text-xs text-muted-foreground mt-1">
                      You bypassed the password check and logged in as the Administrator! In a real application, the SQL engine processed this query and returned the first matched record without evaluating the password segment.
                    </p>
                  </div>
                </motion.div>
              ) : loginStatus === 'failed' ? (
                <motion.div initial={{ scale: 0.95, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} className="p-4 bg-status-fail/10 border border-status-fail/20 text-status-fail rounded-lg flex items-start gap-3">
                  <AlertCircle size={20} className="shrink-0 mt-0.5" />
                  <div>
                    <strong className="text-sm font-semibold">LOGIN FAILED!</strong>
                    <p className="text-xs text-muted-foreground mt-1">
                      Invalid credentials. The simulated query did not find a match. Review how unsafe input handling can change query control flow.
                    </p>
                  </div>
                </motion.div>
              ) : (
                <div className="p-4 bg-surface border border-dashed border-border rounded-lg text-center text-muted-foreground text-xs py-8">
                  Fill in the login form and hit &quot;Log In&quot; to test query response.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Vulnerable Source Code Tab */}
      {activeTab === 'vulnerable' && (
        <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Code size={18} className="text-cyber-red" />
            <h2 className="text-sm font-semibold text-status-fail">Vulnerable Backend Code (SQL Concatenation)</h2>
          </div>
          <p className="text-xs text-muted-foreground">
            This vulnerability occurs because user input is directly concatenated into the SQL statement as executable code without sanitization.
          </p>
          <pre className="p-4 bg-background border border-border rounded-lg font-mono text-xs text-status-fail overflow-x-auto">
{`// Vulnerable Node.js / PHP database handler
const express = require('express');
const app = express();

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;

  // CRITICAL VULNERABILITY: Direct string interpolation
  const query = \`SELECT * FROM users WHERE username = '\${username}' AND password = '\${password}';\`;

  db.query(query, (err, results) => {
    if (results.length > 0) {
      res.json({ success: true, user: results[0] });
    } else {
      res.status(401).json({ success: false });
    }
  });
});`}
          </pre>
        </div>
      )}

      {/* Secure Fix Code Tab */}
      {activeTab === 'secure' && (
        <div className="bg-surface border border-border rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Code size={18} className="text-status-pass" />
            <h2 className="text-sm font-semibold text-status-pass">Secure Backend Code (Parameterized Queries)</h2>
          </div>
          <p className="text-xs text-muted-foreground">
            Fix this vulnerability by using <strong className="text-foreground">Parameterized Queries</strong> (Prepared Statements). The input parameters are handled strictly as literal values, never as executable SQL instructions.
          </p>
          <pre className="p-4 bg-background border border-border rounded-lg font-mono text-xs text-status-pass overflow-x-auto">
{`// Secured Node.js database handler
const express = require('express');
const app = express();

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;

  // SECURE IMPLEMENTATION: Prepared statements using placeholders (?)
  const query = 'SELECT * FROM users WHERE username = ? AND password = ?;';

  // The database engine parses the query FIRST, then binds the arguments safely
  db.query(query, [username, password], (err, results) => {
    if (results.length > 0) {
      res.json({ success: true, user: results[0] });
    } else {
      res.status(401).json({ success: false });
    }
  });
});`}
          </pre>
        </div>
      )}
    </div>
  );
}
