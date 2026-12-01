import type { Metadata } from 'next';
import { Braces, KeyRound, ShieldAlert, Terminal } from 'lucide-react';
import { apiEndpoints, apiGroups } from '@/lib/api-catalog';

export const metadata: Metadata = {
  title: 'API Reference',
  description:
    'The CyberKit HTTP API: every JSON endpoint, its request body, rate limits, and the environment variables that unlock optional providers.',
  alternates: {
    canonical: '/docs',
  },
};

const endpointByPath = new Map(apiEndpoints.map((endpoint) => [endpoint.path, endpoint]));

export default function ApiDocsPage() {
  return (
    <div className="page-shell-tight max-w-5xl space-y-8">
      <header className="max-w-3xl space-y-3">
        <div className="badge badge-cyan">{apiEndpoints.length} endpoints</div>
        <h1 className="text-2xl font-bold md:text-3xl">HTTP API reference</h1>
        <p className="text-sm leading-6 text-muted-foreground md:text-base">
          Every capability that cannot run in the browser is exposed as a JSON endpoint under
          <code className="mx-1 rounded bg-[color:var(--panel-subtle)] px-1.5 py-0.5 text-xs">/api</code>
          so the same checks can be scripted. The browser UI uses these endpoints directly; nothing here
          requires an account.
        </p>
      </header>

      <section className="glass-card space-y-4 p-5" aria-labelledby="api-conventions">
        <h2 id="api-conventions" className="flex items-center gap-2 text-sm font-semibold">
          <Terminal size={15} className="text-cyber-cyan" /> Conventions
        </h2>
        <ul className="space-y-2 text-sm leading-6 text-muted-foreground">
          <li>
            <span className="text-foreground">Transport.</span> POST and PUT endpoints take a JSON body and
            answer with JSON. Every response carries <code>success</code>; failures add{' '}
            <code>errorCode</code>, <code>message</code>, and <code>retryable</code>.
          </li>
          <li>
            <span className="text-foreground">Target validation.</span> Hostnames and URLs are resolved before
            any request is issued, and private, loopback, link-local, multicast, and cloud metadata addresses
            are rejected. A target cannot be pointed at the server&apos;s own network.
          </li>
          <li>
            <span className="text-foreground">Budgets.</span> Outbound requests run against an absolute
            deadline and a streamed size limit, so a slow or oversized target cannot pin the worker.
          </li>
          <li>
            <span className="text-foreground">Rate limits.</span> Throttled endpoints enforce a per-caller and
            per-target window. A limited response carries <code>Retry-After</code>; honour it instead of
            retrying immediately.
          </li>
        </ul>
      </section>

      {apiGroups.map((group) => (
        <section key={group.id} aria-labelledby={`${group.id}-group`} className="space-y-4">
          <div>
            <h2 id={`${group.id}-group`} className="text-xl font-semibold">
              {group.title}
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">{group.description}</p>
          </div>

          <div className="space-y-4">
            {group.paths.map((path) => {
              const endpoint = endpointByPath.get(path);
              if (!endpoint) return null;
              return (
                <article key={path} className="glass-card p-5">
                  <div className="flex flex-wrap items-center gap-2">
                    {endpoint.methods.map((method) => (
                      <span key={method} className="badge badge-green font-mono text-xs">
                        {method}
                      </span>
                    ))}
                    <code className="font-mono text-sm text-foreground">{endpoint.path}</code>
                    {endpoint.rateLimited ? (
                      <span className="badge badge-amber text-xs">Rate limited</span>
                    ) : (
                      <span className="badge badge-cyan text-xs">Unlimited</span>
                    )}
                  </div>

                  <p className="mt-3 text-sm leading-6 text-muted-foreground">{endpoint.summary}</p>

                  {endpoint.parameters.length > 0 && (
                    <div className="mt-4 overflow-x-auto">
                      <table className="w-full min-w-[34rem] border-collapse text-left text-sm">
                        <thead>
                          <tr className="text-xs uppercase tracking-wider text-muted-foreground">
                            <th className="border-b border-border pb-2 pr-4 font-medium">Field</th>
                            <th className="border-b border-border pb-2 pr-4 font-medium">Type</th>
                            <th className="border-b border-border pb-2 font-medium">Description</th>
                          </tr>
                        </thead>
                        <tbody>
                          {endpoint.parameters.map((parameter) => (
                            <tr key={parameter.name} className="align-top">
                              <td className="border-b border-border py-2 pr-4 font-mono text-xs text-foreground">
                                {parameter.name}
                                {parameter.required && <span className="ml-1 text-cyber-red">*</span>}
                              </td>
                              <td className="border-b border-border py-2 pr-4 font-mono text-xs text-muted-foreground">
                                {parameter.type}
                              </td>
                              <td className="border-b border-border py-2 text-muted-foreground">
                                {parameter.description}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  <div className="mt-4 grid gap-4 lg:grid-cols-2">
                    <div>
                      <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        <Braces size={12} /> Response fields
                      </h3>
                      <p className="mt-2 font-mono text-xs leading-6 text-muted-foreground">
                        {endpoint.returns.join(', ')}
                      </p>
                    </div>
                    <div>
                      <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        <ShieldAlert size={12} /> Behaviour
                      </h3>
                      <ul className="mt-2 space-y-1.5 text-xs leading-6 text-muted-foreground">
                        {endpoint.notes.map((note) => (
                          <li key={note}>{note}</li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  {endpoint.requiresConfiguration && (
                    <p className="mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-border bg-[color:var(--panel-subtle)] px-3 py-2 text-xs text-muted-foreground">
                      <KeyRound size={12} className="text-cyber-amber" />
                      Requires configuration:
                      <span className="font-mono text-foreground">
                        {endpoint.requiresConfiguration.join(', ')}
                      </span>
                    </p>
                  )}

                  {endpoint.example && (
                    <div className="mt-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Request body
                      </h3>
                      <pre className="mt-2 overflow-x-auto rounded-lg border border-border bg-background p-3 font-mono text-xs leading-6">
                        <code>{endpoint.example}</code>
                      </pre>
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        </section>
      ))}

      <section className="glass-card p-5" aria-labelledby="api-limits">
        <h2 id="api-limits" className="text-sm font-semibold">
          What the API deliberately does not do
        </h2>
        <ul className="mt-3 space-y-2 text-sm leading-6 text-muted-foreground">
          <li>No endpoint accepts credentials, session tokens, or plaintext secrets.</li>
          <li>
            Password breach checks accept only a five-character SHA-1 prefix, so the plaintext never leaves the
            client.
          </li>
          <li>
            Cloud Sync stores an opaque client-encrypted envelope; the server cannot read the backup contents.
          </li>
          <li>Targets on private networks are refused, which makes the endpoints useless as an SSRF pivot.</li>
        </ul>
      </section>
    </div>
  );
}
