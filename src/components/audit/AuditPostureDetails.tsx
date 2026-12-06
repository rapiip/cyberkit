import type { ReactNode } from 'react';

export interface DnsPosture {
  spf: string[];
  dmarc: string | null;
  mx: string[];
  caa: Array<{ issue?: string; issuewild?: string }>;
  dnssec: string;
}

export interface TlsDetails {
  keyType?: string;
  bits: number | null;
  minimumKeyBits?: number | null;
  signatureAlgorithm: string | null;
  subjectAltNames: string[];
  hostnameCovered: boolean | null;
  hostnameError?: string | null;
  ocspStapled: boolean;
  ocspStatus?: 'stapled' | 'not-stapled' | 'unavailable';
  ocspUrls?: string[];
  isSelfSigned: boolean;
  daysRemaining: number | null;
  weakProtocol: boolean;
  weakCipher: boolean;
  weakKey: boolean;
}

export interface TlsPayload {
  protocol: string;
  cipher: { name?: string; standardName?: string } | null;
  issuer: string;
  subject: string;
  validTo: string;
  details?: TlsDetails | null;
}

export interface ResourceInventory {
  origins: string[];
  iframes: string[];
  scripts: string[];
  stylesheets: string[];
  images: string[];
  forms: string[];
  sri: { covered: number; eligible: number };
}

export interface CorsProbe {
  origin: string;
  status: number;
  allowOrigin: string | null;
  allowCredentials: boolean;
  vary: string | null;
}

interface AuditPostureDetailsProps {
  dnsPosture: DnsPosture | null;
  tlsPayload: TlsPayload | null;
  resourceInventory: ResourceInventory | null;
  corsProbes: CorsProbe[];
}

function PostureRow({ label, value, valueClass = 'text-foreground' }: { label: string; value: ReactNode; valueClass?: string }) {
  return (
    <div className="flex items-start justify-between gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={`break-all text-right font-mono text-xs ${valueClass}`}>{value}</dd>
    </div>
  );
}

export function AuditPostureDetails({
  dnsPosture,
  tlsPayload,
  resourceInventory,
  corsProbes,
}: AuditPostureDetailsProps) {
  if (!dnsPosture && !tlsPayload?.details && !resourceInventory && corsProbes.length === 0) {
    return null;
  }

  return (
    <section className="glass-card p-6 space-y-5" aria-labelledby="advanced-inspection-heading">
      <div>
        <p className="app-section-label mb-2">Advanced inspection</p>
        <h2 id="advanced-inspection-heading" className="text-lg font-semibold text-foreground">Posture details</h2>
        <p className="mt-1 text-xs text-muted-foreground">Collected from the same single origin. No port, path, or subdomain enumeration is performed.</p>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        {dnsPosture && (
          <div className="rounded-xl border border-border bg-black/10 p-4">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">DNS mail posture</p>
            <dl className="mt-3 space-y-2 text-sm">
              <PostureRow label="SPF" value={dnsPosture.spf.join(' | ') || 'missing'} />
              <PostureRow label="DMARC" value={dnsPosture.dmarc || 'missing'} />
              <PostureRow label="MX" value={dnsPosture.mx.join(', ') || 'none'} />
              <PostureRow label="CAA" value={dnsPosture.caa.map((entry) => entry.issue || entry.issuewild || 'unknown').join(', ') || 'none'} />
              <PostureRow label="DNSSEC" value="not verifiable here" />
            </dl>
          </div>
        )}

        {tlsPayload?.details && (
          <div className="rounded-xl border border-border bg-black/10 p-4">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">TLS certificate matrix</p>
            <dl className="mt-3 space-y-2 text-sm">
              <PostureRow
                label="Protocol / cipher"
                value={`${tlsPayload.protocol} / ${tlsPayload.cipher?.name || tlsPayload.cipher?.standardName || 'unknown'}`}
              />
              <PostureRow
                label="Key / signature"
                value={`${tlsPayload.details.bits ?? 'n/a'} bit${tlsPayload.details.keyType ? ` ${tlsPayload.details.keyType}` : ''} / ${tlsPayload.details.signatureAlgorithm || 'unknown'}`}
              />
              <PostureRow
                label="Hostname covered"
                value={tlsPayload.details.hostnameCovered === null ? 'unknown' : tlsPayload.details.hostnameCovered ? 'yes' : 'no'}
                valueClass={
                  tlsPayload.details.hostnameCovered === null
                    ? 'text-muted-foreground'
                    : tlsPayload.details.hostnameCovered
                      ? 'font-semibold text-status-pass'
                      : 'font-semibold text-status-fail'
                }
              />
              <PostureRow
                label="OCSP stapling"
                value={tlsPayload.details.ocspStatus || (tlsPayload.details.ocspStapled ? 'stapled' : 'not-stapled')}
              />
              <PostureRow label="Expires in" value={`${tlsPayload.details.daysRemaining ?? 'unknown'} day(s)`} />
              <PostureRow label="SAN" value={tlsPayload.details.subjectAltNames.slice(0, 6).join(', ') || 'none'} />
            </dl>
          </div>
        )}
      </div>

      {corsProbes.length > 0 && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">CORS reflection probes</p>
            <span className="text-xs text-muted-foreground">Sent from a disposable origin; responses are read, never stored.</span>
          </div>
          <div className="mt-3 space-y-2">
            {corsProbes.map((probe) => {
              const reflected = probe.allowOrigin === probe.origin;
              return (
                <div key={probe.origin} className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-border bg-surface px-3 py-2 text-xs">
                  <span className="font-mono text-foreground">{probe.origin}</span>
                  <span className="text-muted-foreground">preflight HTTP {probe.status || 'error'}</span>
                  <span className={reflected ? 'font-semibold text-status-fail' : 'text-status-pass'}>
                    {probe.allowOrigin ? `ACAO: ${probe.allowOrigin}` : 'no ACAO'}
                    {probe.allowCredentials ? ' · credentials' : ''}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {resourceInventory && (
        <div className="rounded-xl border border-border bg-black/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Resource inventory</p>
            <span className="text-xs text-muted-foreground">SRI {resourceInventory.sri.covered}/{resourceInventory.sri.eligible}</span>
          </div>
          <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-sm">
            <div><p className="text-xs text-muted-foreground">External origins</p><p className="font-mono text-lg font-semibold text-foreground">{resourceInventory.origins.length}</p></div>
            <div><p className="text-xs text-muted-foreground">Scripts</p><p className="font-mono text-lg font-semibold text-foreground">{resourceInventory.scripts.length}</p></div>
            <div><p className="text-xs text-muted-foreground">Stylesheets</p><p className="font-mono text-lg font-semibold text-foreground">{resourceInventory.stylesheets.length}</p></div>
            <div><p className="text-xs text-muted-foreground">Iframes</p><p className="font-mono text-lg font-semibold text-foreground">{resourceInventory.iframes.length}</p></div>
          </div>
          {resourceInventory.origins.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-2">
              {resourceInventory.origins.slice(0, 20).map((origin) => (
                <span key={origin} className="rounded-lg border border-border bg-surface px-3 py-1 font-mono text-xs text-foreground">{origin}</span>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
