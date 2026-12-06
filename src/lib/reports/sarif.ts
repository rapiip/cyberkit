import type { Finding, FindingSeverity } from '@/lib/tools/types';
import { fingerprintFinding, type TriageStatus } from '@/lib/triage';

/**
 * SARIF 2.1.0 output.
 *
 * GitHub Code Scanning, Azure DevOps, and most CI security dashboards accept
 * SARIF, so a CyberKit audit can land in the same place as a SAST or dependency
 * scanner instead of living as a Markdown file nobody opens.
 */

export interface ExportFinding extends Finding {
  target?: string;
  toolName?: string;
  fingerprint?: string;
  triageStatus?: TriageStatus;
  triageNote?: string;
  triageOwner?: string;
}

export interface SarifOptions {
  toolName?: string;
  toolVersion?: string;
  informationUri?: string;
  defaultTarget?: string;
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        semanticVersion: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          help: { text: string; markdown?: string };
          defaultConfiguration: { level: 'error' | 'warning' | 'note' };
          properties: {
            severity: FindingSeverity;
            'security-severity': string;
            confidence: string;
            tags: string[];
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
      partialFingerprints: Record<string, string>;
      properties: Record<string, string>;
    }>;
  }>;
}

const LEVELS: Record<FindingSeverity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

// GitHub Code Scanning numeric security-severity scale (0.0 - 10.0)
const SECURITY_SEVERITY_SCORE: Record<FindingSeverity, string> = {
  critical: '9.5',
  high: '7.5',
  medium: '5.5',
  low: '3.0',
  info: '1.0',
};

function safeRuleId(value: string) {
  const cleaned = value.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  return cleaned || 'cyberkit-finding';
}

function pascalRuleName(value: string) {
  const tokens = value
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((word) => word[0].toUpperCase() + word.slice(1));
  const combined = tokens.join('').slice(0, 120);
  return combined || 'CyberKitFinding';
}

function artifactUri(target?: string) {
  const value = (target ?? '').trim();
  if (!value) return 'https://cyberkit.local/unknown-target';
  if (/^https?:\/\//i.test(value)) return value;
  return `https://${value.replace(/^\/+/, '')}`;
}

/**
 * Triage status is carried as a result property rather than by dropping the
 * result, so a reviewer still sees that the issue was triaged instead of
 * wondering why the scanner went quiet.
 */
export function toSarif(findings: ExportFinding[], options: SarifOptions = {}): SarifLog {
  const toolName = options.toolName ?? 'CyberKit';
  const semanticVersion = options.toolVersion ?? '0.4.0';
  const informationUri = options.informationUri ?? 'https://github.com/rapiip/cyberkit';
  const ruleMap = new Map<string, SarifLog['runs'][number]['tool']['driver']['rules'][number]>();

  for (const finding of findings) {
    const id = safeRuleId(finding.id);
    if (ruleMap.has(id)) continue;
    ruleMap.set(id, {
      id,
      name: pascalRuleName(finding.title),
      shortDescription: { text: finding.title.slice(0, 500) },
      help: {
        text: `${finding.remediation}\n\nEvidence: ${finding.evidence}${
          finding.references.length ? `\n\nReferences: ${finding.references.join(', ')}` : ''
        }`,
        markdown: [
          `**Remediation:** ${finding.remediation}`,
          '',
          `**Evidence:** \`${finding.evidence.replace(/`/g, "'")}\``,
          finding.references.length
            ? `\n**References:**\n${finding.references.map((reference) => `- ${reference}`).join('\n')}`
            : '',
        ].join('\n'),
      },
      defaultConfiguration: { level: LEVELS[finding.severity] },
      properties: {
        severity: finding.severity,
        'security-severity': SECURITY_SEVERITY_SCORE[finding.severity],
        confidence: finding.confidence,
        tags: ['security', 'cyberkit', finding.source].filter(Boolean).slice(0, 10),
      },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            semanticVersion,
            informationUri,
            rules: [...ruleMap.values()],
          },
        },
        results: findings.map((finding) => {
          const target = finding.target ?? options.defaultTarget;
          return {
            ruleId: safeRuleId(finding.id),
            level: LEVELS[finding.severity],
            message: {
              text: `${finding.title}\n\n${finding.evidence}\n\nRemediation: ${finding.remediation}`.slice(0, 4_000),
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: artifactUri(target) },
                },
              },
            ],
            partialFingerprints: {
              cyberkitFindingV1:
                finding.fingerprint ?? fingerprintFinding({ target, finding }),
            },
            properties: {
              severity: finding.severity,
              confidence: finding.confidence,
              source: finding.source,
              ...(finding.toolName ? { tool: finding.toolName } : {}),
              ...(finding.triageStatus ? { triageStatus: finding.triageStatus } : {}),
              ...(finding.triageOwner ? { triageOwner: finding.triageOwner } : {}),
              ...(finding.triageNote ? { triageNote: finding.triageNote } : {}),
            },
          };
        }),
      },
    ],
  };
}
