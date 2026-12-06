'use client';

import { useEffect } from 'react';
import Link from 'next/link';
import { motion } from 'framer-motion';
import {
  FlaskConical,
  AlertTriangle,
  Code,
  ArrowRight,
  CheckCircle2,
  RotateCcw,
  Database,
  MessageSquareWarning,
  Globe,
  KeyRound,
  Lock,
  ShieldAlert,
  Server,
  Fingerprint,
  type LucideIcon,
} from 'lucide-react';
import { securityLabs as labs, type LabDefinition } from '@/lib/labs';
import { useLabProgressStore } from '@/lib/store/labs';

const difficultyBadge: Record<LabDefinition['difficulty'], string> = {
  Beginner: 'badge-green',
  Intermediate: 'badge-amber',
  Advanced: 'badge-red',
};

const labIcons: Record<string, LucideIcon> = {
  'sql-injection': Database,
  xss: Code,
  'stored-xss': MessageSquareWarning,
  'dom-xss': Globe,
  'auth-bypass': KeyRound,
  idor: Lock,
  csrf: ShieldAlert,
  ssrf: Server,
  jwt: Fingerprint,
};

export default function LabsPage() {
  const completed = useLabProgressStore((state) => state.completed);
  const resetProgress = useLabProgressStore((state) => state.resetProgress);
  const loadFromStorage = useLabProgressStore((state) => state.loadFromStorage);

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  const completedCount = labs.filter((lab) => completed.includes(lab.id)).length;

  return (
    <div className="page-shell-tight max-w-5xl space-y-6">
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="text-2xl font-bold flex items-center gap-2">
          <FlaskConical size={24} className="text-cyber-cyan" /> Security Labs
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          Contained simulation environments for learning common security failures without leaving the local workspace.
        </p>
      </motion.div>

      <div className="glass-card flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="text-sm text-muted-foreground">
          <strong className="text-foreground">{completedCount}</strong> of {labs.length} labs completed
          <span className="ml-2 text-xs">· progress stays in this browser</span>
        </div>
        <div className="flex items-center gap-2">
          <div
            className="h-1.5 w-28 overflow-hidden rounded-full bg-[color:var(--panel-subtle)]"
            role="progressbar"
            aria-valuenow={completedCount}
            aria-valuemin={0}
            aria-valuemax={labs.length}
            aria-label="Completed security labs"
          >
            <div
              className="h-full rounded-full bg-status-pass transition-[width] duration-300"
              style={{ width: `${labs.length ? (completedCount / labs.length) * 100 : 0}%` }}
            />
          </div>
          {completedCount > 0 && (
            <button
              type="button"
              onClick={resetProgress}
              className="flex items-center gap-1 text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
            >
              <RotateCcw size={12} /> Reset progress
            </button>
          )}
        </div>
      </div>

      <div className="glass-card flex items-start gap-3 border-status-warn/20 p-4" role="note">
        <AlertTriangle size={18} className="text-cyber-amber shrink-0 mt-0.5" />
        <div className="text-sm text-muted-foreground">
          <strong className="text-cyber-amber">Sandbox-only education.</strong> These labs run against local simulated targets only. Do not point these concepts at external systems; focus on the mitigation panels before applying changes in real applications.
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
        {labs.map((lab, i) => {
          const isComplete = completed.includes(lab.id);
          const LabIcon = labIcons[lab.id] ?? Code;
          return (
            <motion.div
              key={lab.id}
              initial={{ opacity: 0, y: 20 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: i * 0.06 }}
            >
              <Link href={`/labs/${lab.id}`} className="glass-card interactive-card group flex h-full flex-col p-6 transition-all hover:border-[color:var(--accent-border)]">
                <div className="flex items-center gap-3 mb-3">
                  <div className={`flex h-10 w-10 items-center justify-center rounded-xl border ${lab.accentClass}`}>
                    <LabIcon size={20} />
                  </div>
                  <div>
                    <h2 className="font-semibold transition-colors group-hover:text-foreground">{lab.name}</h2>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className={`badge ${difficultyBadge[lab.difficulty]} text-xs`}>{lab.difficulty}</span>
                      {isComplete && (
                        <span className="inline-flex items-center gap-1 rounded-md border border-status-pass/30 bg-status-pass/10 px-1.5 py-0.5 text-xs text-status-pass">
                          <CheckCircle2 size={11} /> Completed
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <p className="text-sm text-muted-foreground flex-1">{lab.description}</p>
                <div className="flex flex-wrap gap-1.5 mt-4">
                  {lab.topics.map((topic) => (
                    <span key={topic} className="badge border border-border bg-[color:var(--panel-subtle)] text-xs text-muted-foreground">{topic}</span>
                  ))}
                </div>
                <div className="flex items-center gap-1 mt-4 text-xs text-cyber-cyan">
                  {isComplete ? 'Revisit Lab' : 'Start Lab'} <ArrowRight size={12} />
                </div>
              </Link>
            </motion.div>
          );
        })}
      </div>
    </div>
  );
}
