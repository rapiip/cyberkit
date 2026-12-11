import Link from 'next/link';
import Image from 'next/image';
import {
  ArrowRight, ArrowUpRight, AudioWaveform, Boxes, Braces, Cable, FileSearch,
  FlaskConical, Fingerprint, Grid2X2, Layers3, LockKeyhole, Radar, ScanLine,
  ShieldCheck, SquareTerminal,
} from 'lucide-react';
import BrandMark from '@/components/BrandMark';
import type { CatalogStats } from '@/lib/tools/catalog-stats';

const statsIndex = [
  { key: 'workspaces', label: 'Workspaces', icon: Layers3 },
  { key: 'tools', label: 'Security tools', icon: SquareTerminal },
  { key: 'categories', label: 'Tool categories', icon: Grid2X2 },
  { key: 'labs', label: 'Learning labs', icon: FlaskConical },
] as const;

const featured = [
  { title: 'Website security audit', href: 'website-security-audit', icon: ShieldCheck, motif: ScanLine, theme: 'violet',
    description: 'Review TLS certificates, response headers, cookies, and site policies together.' },
  { title: 'Domain & IP intelligence', href: 'domain-ip-intelligence', icon: Radar, motif: Cable, theme: 'mint',
    description: 'Trace DNS records, network ownership, and registration details for a domain or IP.' },
  { title: 'File triage & IOCs', href: 'file-triage-ioc', icon: FileSearch, motif: Fingerprint, theme: 'peach',
    description: 'Inspect file signatures, extract metadata, and find indicators in local files.' },
];
const utilities = [
  { title: 'Password security', slug: 'password-security', icon: LockKeyhole },
  { title: 'Hash & crypto', slug: 'hash-crypto-workbench', icon: Boxes },
  { title: 'CTF decoder', slug: 'ctf-decoder-workbench', icon: Braces },
];

export default function LandingClient({ stats }: { stats: CatalogStats }) {
  return (
    <>
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <header className="public-header">
        <div className="public-width public-nav">
          <Link className="wordmark" href="/" aria-label="CyberKit home"><BrandMark />CyberKit</Link>
          <nav aria-label="Main navigation">
            <Link href="/workspaces">Workspaces</Link><Link href="/labs">Security labs</Link><Link href="/docs">API reference</Link>
          </nav>
          <Link href="/dashboard" className="nav-launch">Open console <ArrowUpRight size={15} /></Link>
        </div>
      </header>

      <main id="main-content">
        <section className="signal-hero" aria-labelledby="landing-title">
          <div className="public-width hero-layout">
            <div className="hero-copy">
              <p className="hero-kicker"><span aria-hidden="true" /> Local-first security toolkit</p>
              <h1 id="landing-title">Security tools,<br />one workbench.</h1>
              <p className="hero-description">Inspect websites, trace domains, and analyze files in focused workspaces. Open your console and get to work.</p>
              <div className="hero-actions">
                <Link className="launch-action" href="/dashboard"><SquareTerminal size={18} />Launch console</Link>
                <Link className="browse-action" href="/workspaces">Browse workspaces <ArrowRight size={16} /></Link>
              </div>
            </div>
            <figure className="signal-figure">
              <div className="signal-field p-6" aria-hidden="true">
                <i /><i /><i /><i />
                <Image src="/signal-knot.webp" width={986} height={1000} alt="" preload sizes="(max-width: 700px) 72vw, 390px" />
              </div>
              <figcaption><span><AudioWaveform size={14} /> Signal topology</span><span>Trefoil mesh</span></figcaption>
            </figure>
          </div>
        </section>

        <div className="catalog-totals"><dl className="public-width totals-grid">
          {statsIndex.map((stat) => (
            <div className="catalog-total" key={stat.key}>
              <stat.icon size={19} aria-hidden="true" /><dt>{stat.label}</dt><dd>{stats[stat.key]}</dd>
            </div>
          ))}
        </dl></div>

        <section className="public-width workspace-selection" aria-labelledby="featured-title">
          <div className="directory-heading">
            <div><h2 id="featured-title">Featured workspaces</h2><p>Choose a starting point for your investigation.</p></div>
            <Link className="directory-link" href="/workspaces">All workspaces <ArrowRight size={15} /></Link>
          </div>
          <div className="feature-grid">
            {featured.map(({ title, href, icon: Icon, motif: Motif, theme, description }) => (
              <Link href={`/workspaces/${href}`} key={href} className={`feature-entry feature-${theme}`}>
                <div className="feature-art" aria-hidden="true"><Motif /><span><Icon size={24} strokeWidth={1.65} /></span></div>
                <div className="feature-info"><h3>{title}<ArrowUpRight size={17} /></h3><p>{description}</p></div>
              </Link>
            ))}
          </div>
          <div className="utility-links">
            <span>More workbenches</span>
            {utilities.map(({ title, slug, icon: Icon }) => <Link key={slug} href={`/workspaces/${slug}`}><Icon size={16} />{title}<ArrowUpRight size={13} /></Link>)}
          </div>
        </section>
      </main>
      <footer className="public-footer"><div className="public-width">
        <Link className="wordmark" href="/"><BrandMark />CyberKit</Link>
        <nav aria-label="Footer"><Link href="/about">About</Link><Link href="/docs">API reference</Link><Link href="/changelog">Changelog</Link></nav>
      </div></footer>
    </>
  );
}
