import type { ReactNode } from 'react';

type Tone = 'neutral' | 'error' | 'success' | 'warning' | 'info';

type StatePanelProps = {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
  tone?: Tone;
  compact?: boolean;
  headingAs?: 'h1' | 'h2' | 'h3';
};

const toneStyles: Record<Tone, { card: string; iconBox: string; role?: string }> = {
  neutral: {
    card: '',
    iconBox: 'border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] text-cyber-cyan',
  },
  error: {
    card: 'border-status-fail/20',
    iconBox: 'border-status-fail/20 bg-status-fail/10 text-status-fail',
    role: 'alert',
  },
  success: {
    card: 'border-status-pass/20',
    iconBox: 'border-status-pass/20 bg-status-pass/10 text-status-pass',
  },
  warning: {
    card: 'border-status-warn/20',
    iconBox: 'border-status-warn/20 bg-status-warn/10 text-status-warn',
  },
  info: {
    card: 'border-cyber-blue/20',
    iconBox: 'border-cyber-blue/20 bg-cyber-blue/10 text-cyber-blue',
  },
};

export default function StatePanel({
  icon,
  title,
  description,
  action,
  tone = 'neutral',
  compact = false,
  headingAs = 'h2',
}: StatePanelProps) {
  const styles = toneStyles[tone];
  const Heading = headingAs;
  return (
    <div
      className={`glass-card ${compact ? 'flex items-start gap-3 p-4' : 'p-10 text-center'} ${styles.card}`}
      role={styles.role}
    >
      <div
        aria-hidden="true"
        className={`flex shrink-0 items-center justify-center rounded-xl border ${compact ? 'h-9 w-9' : 'mx-auto mb-4 h-12 w-12'} ${styles.iconBox}`}
      >
        {icon}
      </div>
      <div className="min-w-0">
        <Heading className="text-base font-semibold text-foreground">{title}</Heading>
        <p className={`mt-1 text-sm text-muted-foreground ${compact ? 'break-words' : 'mx-auto max-w-md'}`}>{description}</p>
        {action && <div className={compact ? 'mt-2' : 'mt-4'}>{action}</div>}
      </div>
    </div>
  );
}
