'use client';

import { useEffect } from 'react';
import { motion } from 'framer-motion';
import { CheckCircle2, RotateCcw } from 'lucide-react';
import { useLabProgressStore } from '@/lib/store/labs';

/**
 * Reads a single lab's completion flag and hydrates the local-only store once
 * on mount. The store default is empty so server and first client render match;
 * stored progress is applied after hydration.
 */
export function useLabProgress(labId: string) {
  const completed = useLabProgressStore((state) => state.completed.includes(labId));
  const markComplete = useLabProgressStore((state) => state.markComplete);
  const loadFromStorage = useLabProgressStore((state) => state.loadFromStorage);

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  return { completed, markComplete };
}

interface LabCompleteBannerProps {
  completed: boolean;
  /** Copy shown once the lab is marked solved. */
  message?: string;
  onReset?: () => void;
}

export function LabCompleteBanner({ completed, message, onReset }: LabCompleteBannerProps) {
  if (!completed) return null;

  return (
    <motion.div
      initial={{ opacity: 0, y: -6 }}
      animate={{ opacity: 1, y: 0 }}
      className="glass-card flex items-center gap-3 border-status-pass/25 p-3 text-xs"
      role="status"
      aria-live="polite"
    >
      <CheckCircle2 size={16} className="shrink-0 text-status-pass" />
      <span className="flex-1 text-muted-foreground">
        <strong className="text-status-pass">Lab complete.</strong>{' '}
        {message ?? 'Progress is stored in this browser only and never leaves your device.'}
      </span>
      {onReset && (
        <button
          type="button"
          onClick={onReset}
          className="flex items-center gap-1 font-mono text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
        >
          <RotateCcw size={12} /> Reset scenario
        </button>
      )}
    </motion.div>
  );
}
