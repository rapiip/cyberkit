import { Code, ExternalLink, FileText, FlaskConical, Globe, Shield, Wrench } from 'lucide-react';
import Link from 'next/link';
import BrandMark from '@/components/BrandMark';
import { catalogStats } from '@/lib/tools/catalog-stats';

const techStack = [
  { name: 'Next.js 16', desc: 'App Router framework' },
  { name: 'TypeScript', desc: 'Strict type safety' },
  { name: 'Tailwind CSS v4', desc: 'Design tokens & styling' },
  { name: 'Framer Motion', desc: 'Accessible transitions' },
  { name: 'Zustand', desc: 'Local-first state' },
  { name: 'Lucide Icons', desc: 'Icon system' },
  { name: 'Web Crypto API', desc: 'In-browser crypto & E2EE' },
  { name: 'Vercel', desc: 'Deployment' },
];

export default function AboutPage() {
  return (
    <div className="page-shell-tight max-w-4xl space-y-6">
      <header className="py-6 text-center">
        <div className="mx-auto mb-4 flex h-16 w-16 items-center justify-center rounded-3xl border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)]">
          <BrandMark />
        </div>
        <div className="mx-auto mb-3 w-fit rounded-full border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] px-3 py-1 text-xs text-cyber-cyan">
          Local-first security console
        </div>
        <h1 className="text-2xl font-bold md:text-3xl">CyberKit</h1>
        <p className="mx-auto mt-2 max-w-2xl text-muted-foreground">
          A focused cybersecurity workspace for web security audits, DNS/IP intelligence, encoding,
          hashing, file triage, watchlist monitoring, and contained learning labs.
        </p>
      </header>

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        {[
          { icon: <Wrench size={20} aria-hidden="true" />, value: catalogStats.tools, label: 'Tools' },
          { icon: <Shield size={20} aria-hidden="true" />, value: catalogStats.workspaces, label: 'Workspaces' },
          { icon: <FlaskConical size={20} aria-hidden="true" />, value: catalogStats.labs, label: 'Labs' },
          { icon: <FileText size={20} aria-hidden="true" />, value: '∞', label: 'Local Reports' },
        ].map((stat) => (
          <div key={stat.label} className="glass-card p-4 text-center">
            <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-2xl border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] text-cyber-cyan">
              {stat.icon}
            </div>
            <div className="text-2xl font-bold">{stat.value}</div>
            <div className="text-xs uppercase tracking-[0.18em] text-muted-foreground">{stat.label}</div>
          </div>
        ))}
      </div>

      <section className="glass-card p-6">
        <h2 className="mb-4 flex items-center gap-2 font-semibold"><Code size={18} aria-hidden="true" /> Tech Stack</h2>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {techStack.map((t) => (
            <div key={t.name} className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3 text-center">
              <div className="text-sm font-medium">{t.name}</div>
              <div className="text-xs text-muted-foreground">{t.desc}</div>
            </div>
          ))}
        </div>
      </section>

      <section className="glass-card p-6">
        <h2 className="mb-4 font-semibold">Key Capabilities</h2>
        <div className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
          {[
            'Real defensive tools with structured findings',
            'Client-side execution for sensitive data & files',
            'No login required (local-first guest workflow)',
            'Command palette (Ctrl+K / Cmd+K) with value commands',
            'Watchlist regression monitoring & encrypted share links',
            'Interactive sandboxed OWASP security labs',
            'Export reports as SARIF, HTML, CSV, Markdown, JSON, and PDF',
            'Dark & Light themes with keyboard-first accessibility',
          ].map((f) => (
            <div key={f} className="flex items-center gap-2 text-muted-foreground">
              <div className="h-1.5 w-1.5 shrink-0 rounded-full bg-cyber-cyan" aria-hidden="true" />
              {f}
            </div>
          ))}
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-center gap-4">
        <a href="https://github.com/rapiip/cyberkit" target="_blank" rel="noopener noreferrer" className="btn-cyber btn-secondary">
          <ExternalLink size={16} aria-hidden="true" /> GitHub
        </a>
        <Link href="/workspaces" className="btn-cyber btn-primary">
          <Globe size={16} aria-hidden="true" /> Explore Workspaces
        </Link>
      </div>
    </div>
  );
}
