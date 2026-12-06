import exifr from 'exifr';
import { fileTypeFromBuffer } from 'file-type';
import { md5Bytes } from './hash';

export const LOCAL_ANALYSIS_MAX_FILE_BYTES = 15 * 1024 * 1024;

export interface SecretScanOptions {
  allowlist: string[];
  ignoreComments: boolean;
  ignoreTestFixtures: boolean;
  minEntropy: number;
}

export interface SecretFinding {
  type: string;
  fileName: string;
  location: string;
  line: number;
  column: number;
  confidence: 'high' | 'medium' | 'low';
  maskedPreview: string;
  ruleId: string;
}

export interface IocEntry {
  type: 'ip' | 'domain' | 'url' | 'email' | 'hash';
  value: string;
  normalized: string;
  defanged: boolean;
  valid: boolean;
  confidence: 'high' | 'medium' | 'low';
  source: string;
}

export interface FileTriageReport {
  fileName: string;
  fileSize: number;
  declaredMime: string;
  extension: string;
  detectedMime: string;
  detectedExtension: string;
  magicBytes: string;
  mimeMismatch: boolean;
  extensionMismatch: boolean;
  hashes: { sha256: string; sha1: string; md5: string };
  entropy: number;
  printableStrings: string[];
  metadata: Record<string, unknown>;
  embeddedUrls: string[];
  iocs: IocEntry[];
}

interface SecretRule {
  id: string;
  type: string;
  regex: RegExp;
  entropyTarget?: 'full' | 'capture';
  minEntropy?: number;
  confidence: 'high' | 'medium' | 'low';
  priority: number;
}

const SECRET_RULES: SecretRule[] = [
  { id: 'private-key', type: 'Private Key Block', regex: /-----BEGIN(?: RSA| EC| DSA| OPENSSH| ENCRYPTED)? PRIVATE KEY-----/g, confidence: 'high', priority: 100 },
  { id: 'aws-access-key', type: 'AWS Access Key', regex: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g, entropyTarget: 'full', minEntropy: 2.8, confidence: 'high', priority: 95 },
  { id: 'aws-secret-key', type: 'AWS Secret Key', regex: /(?:aws_secret_access_key|aws_secret|secret_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi, entropyTarget: 'capture', minEntropy: 3.2, confidence: 'high', priority: 95 },
  { id: 'github-classic-token', type: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,255}\b/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'high', priority: 95 },
  { id: 'github-fgpat', type: 'GitHub Fine-Grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'high', priority: 95 },
  { id: 'anthropic-key', type: 'Anthropic API Key', regex: /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{20,}/g, entropyTarget: 'full', minEntropy: 3.2, confidence: 'high', priority: 95 },
  { id: 'stripe-live-key', type: 'Stripe Live Key', regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'high', priority: 92 },
  { id: 'slack-token', type: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,200}(?![A-Za-z0-9-])/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'high', priority: 92 },
  { id: 'npm-token', type: 'npm Access Token', regex: /\bnpm_[A-Za-z0-9]{36}\b/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'high', priority: 90 },
  { id: 'pypi-token', type: 'PyPI API Token', regex: /\bpypi-[A-Za-z0-9_-]{32,}/g, entropyTarget: 'full', minEntropy: 3.2, confidence: 'high', priority: 90 },
  { id: 'huggingface-token', type: 'Hugging Face Token', regex: /\bhf_[A-Za-z0-9]{20,}\b/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'high', priority: 90 },
  { id: 'azure-sas', type: 'Azure SAS Signature', regex: /sv=\d{4}-\d{2}-\d{2}&[^"'\s]*?sig=([A-Za-z0-9%+/=]{24,})/gi, entropyTarget: 'capture', minEntropy: 3.0, confidence: 'high', priority: 88 },
  { id: 'db-connection-uri', type: 'Database URI with Credentials', regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s/"']+:([^@\s/"']{6,})@[^\s"']+/gi, entropyTarget: 'capture', minEntropy: 2.8, confidence: 'high', priority: 88 },
  { id: 'gcp-service-account', type: 'GCP Service Account Key', regex: /"private_key_id"\s*:\s*"([a-f0-9]{40})"/gi, entropyTarget: 'capture', minEntropy: 3.0, confidence: 'high', priority: 88 },
  { id: 'openai-key', type: 'OpenAI API Key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, entropyTarget: 'full', minEntropy: 3.2, confidence: 'medium', priority: 80 },
  { id: 'jwt-bearer', type: 'JWT Bearer Token', regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g, entropyTarget: 'full', minEntropy: 3.0, confidence: 'medium', priority: 75 },
  { id: 'generic-api-key', type: 'Generic API Key', regex: /(?:api[_-]?key|api[_-]?secret|access[_-]?token|client[_-]?secret)\s*[:=]\s*["']?([A-Za-z0-9._\-/+=]{12,})["']?/gi, entropyTarget: 'capture', minEntropy: 3.1, confidence: 'medium', priority: 50 },
  { id: 'generic-password', type: 'Generic Secret Assignment', regex: /(?:secret|password|passwd|pwd|token)\s*[:=]\s*["']?([^\s"'`]{8,})["']?/gi, entropyTarget: 'capture', minEntropy: 3.4, confidence: 'low', priority: 40 },
];

const SINGLE_LINE_COMMENT_PREFIXES = ['//', '#', ';', '--', '<!--'];
const FIXTURE_PATH_PATTERN = /(^|[\\/])(?:__fixtures__|fixtures|tests?|specs?)([\\/]|$)|\.(?:test|spec|fixture)\./i;
const LOW_SIGNAL_VALUES = /^(?:example|sample|placeholder|changeme|dummy|test|testing|password|secret|token|abcdef|123456|ghp_example|sk_test|sk_live_example)$/i;

const NON_DOMAIN_EXTENSIONS = new Set([
  'js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'json', 'yaml', 'yml', 'toml', 'xml', 'csv',
  'html', 'htm', 'css', 'scss', 'less', 'svg', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico',
  'pdf', 'txt', 'md', 'log', 'env', 'lock', 'map', 'exe', 'dll', 'so', 'dylib', 'bin',
  'zip', 'gz', 'tar', 'bz2', 'xz', 'rar', '7z', 'py', 'go', 'rs', 'java', 'rb', 'php', 'sh', 'ps1',
]);

const EQUIVALENT_EXTENSIONS: Record<string, string[]> = {
  jpg: ['jpg', 'jpeg'],
  jpeg: ['jpg', 'jpeg'],
  htm: ['htm', 'html'],
  html: ['htm', 'html'],
  tif: ['tif', 'tiff'],
  tiff: ['tif', 'tiff'],
  yml: ['yml', 'yaml'],
  yaml: ['yml', 'yaml'],
};

const PLAIN_TEXT_EXTENSIONS = new Set([
  'txt', 'md', 'csv', 'log', 'json', 'xml', 'yaml', 'yml', 'toml', 'ini', 'cfg', 'conf',
  'env', 'js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'css', 'html', 'htm', 'svg', 'py', 'rb',
  'go', 'rs', 'java', 'c', 'h', 'cpp', 'sh', 'bash', 'ps1', 'sql',
]);

function abortIfNeeded(signal?: AbortSignal) {
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
}

export function getFileExtension(fileName: string): string {
  const parts = fileName.toLowerCase().split('.');
  return parts.length > 1 ? parts.at(-1) ?? '' : '';
}

export function shannonEntropy(value: string): number {
  if (!value.length) return 0;
  const counts = new Map<string, number>();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

function byteShannonEntropy(bytes: Uint8Array): number {
  const sampleLen = Math.min(bytes.length, 1024 * 1024);
  if (sampleLen === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < sampleLen; i += 1) {
    freq[bytes[i]] += 1;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i += 1) {
    const count = freq[i];
    if (count > 0) {
      const p = count / sampleLen;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}

export function maskSensitiveValue(value: string): string {
  if (value.length <= 6) return `${value[0] ?? '*'}***${value.at(-1) ?? '*'}`;
  return `${value.slice(0, 4)}***${value.slice(-4)}`;
}

function isFixtureFile(fileName: string) {
  return FIXTURE_PATH_PATTERN.test(fileName);
}

function looksLikeFalsePositive(candidate: string) {
  return LOW_SIGNAL_VALUES.test(candidate) || /(.)\1{5,}/.test(candidate);
}

function withinAllowlist(text: string, allowlist: string[]) {
  const normalizedTerms = allowlist.map((term) => term.trim().toLowerCase()).filter(Boolean);
  if (normalizedTerms.length === 0) return false;
  const lowered = text.toLowerCase();
  return normalizedTerms.some((term) => lowered.includes(term));
}

function pickSecretValue(match: RegExpExecArray, rule: SecretRule) {
  const candidate = rule.entropyTarget === 'capture'
    ? (match[1] ?? match[0]).trim()
    : match[0].trim();
  return candidate.replace(/^['"]|['"]$/g, '');
}

export function scanSecretsInText(
  fileName: string,
  text: string,
  options: SecretScanOptions
): SecretFinding[] {
  const lines = text.split(/\r?\n/);
  if (options.ignoreTestFixtures && isFixtureFile(fileName)) return [];

  const allFindings: SecretFinding[] = [];
  let inBlockComment = false;

  lines.forEach((line, index) => {
    const trimmed = line.trim();
    const startsBlockComment = trimmed.startsWith('/*');
    const endsBlockComment = trimmed.includes('*/');

    const isComment =
      inBlockComment ||
      startsBlockComment ||
      SINGLE_LINE_COMMENT_PREFIXES.some((prefix) => trimmed.startsWith(prefix));

    if (startsBlockComment && !endsBlockComment) {
      inBlockComment = true;
    } else if (inBlockComment && endsBlockComment) {
      inBlockComment = false;
    }

    if (options.ignoreComments && isComment) return;
    if (/cyberkit-ignore\b/i.test(line)) return;
    if (withinAllowlist(line, options.allowlist)) return;

    const lineCandidates: Array<{
      start: number;
      end: number;
      priority: number;
      finding: SecretFinding;
    }> = [];

    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = rule.regex.exec(line)) !== null) {
        const secretValue = pickSecretValue(match, rule);
        if (!secretValue || looksLikeFalsePositive(secretValue)) continue;
        if (rule.minEntropy !== undefined) {
          const entropy = shannonEntropy(secretValue);
          // Honour lowered user thresholds while letting high-confidence prefixed rules (e.g. AWS keys) match at default 3.2.
          const effectiveThreshold =
            options.minEntropy < rule.minEntropy
              ? options.minEntropy
              : rule.priority >= 90
                ? Math.min(rule.minEntropy, options.minEntropy)
                : Math.max(rule.minEntropy, options.minEntropy);
          if (entropy < effectiveThreshold) continue;
        }
        const location = `${fileName}:${index + 1}:${match.index + 1}`;
        lineCandidates.push({
          start: match.index,
          end: match.index + match[0].length,
          priority: rule.priority,
          finding: {
            type: rule.type,
            fileName,
            location,
            line: index + 1,
            column: match.index + 1,
            confidence: rule.confidence,
            maskedPreview: maskSensitiveValue(secretValue),
            ruleId: rule.id,
          },
        });
      }
    }

    // Deduplicate overlapping rule matches on the same line, keeping the highest-priority rule.
    lineCandidates.sort((a, b) => b.priority - a.priority || a.start - b.start);
    const acceptedSpans: Array<{ start: number; end: number }> = [];
    for (const candidate of lineCandidates) {
      const overlaps = acceptedSpans.some(
        (span) => candidate.start < span.end && candidate.end > span.start
      );
      if (overlaps) continue;
      acceptedSpans.push({ start: candidate.start, end: candidate.end });
      allFindings.push(candidate.finding);
    }
  });

  return allFindings.sort((left, right) =>
    left.fileName.localeCompare(right.fileName) || left.line - right.line || left.column - right.column
  );
}

function normalizeDefanged(input: string) {
  return input
    .replace(/hxxps?:\/\//gi, (value) => (value.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\(@\)/g, '@');
}

function validIpv4(value: string) {
  const parts = value.split('.');
  return parts.length === 4 && parts.every((part) => /^\d+$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function validDomain(value: string) {
  if (!/^[a-z0-9.-]+$/i.test(value) || !value.includes('.')) return false;
  if (validIpv4(value)) return false;
  const labels = value.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1].toLowerCase();
  if (!/^[a-z]{2,63}$/.test(tld)) return false;
  if (labels.length === 2 && NON_DOMAIN_EXTENSIONS.has(tld)) return false;
  return labels.every(
    (label) => label.length > 0 && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-')
  );
}

function validEmail(value: string) {
  const parts = value.split('@');
  if (parts.length !== 2) return false;
  return /^[a-zA-Z0-9._%+-]+$/.test(parts[0]) && validDomain(parts[1]);
}

function validUrl(value: string) {
  try {
    const url = new URL(value);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname.includes('.');
  } catch {
    return false;
  }
}

function validHash(value: string) {
  return /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(value);
}

function stripTrailingProse(value: string): string {
  return value.replace(/[.,;!?)\]}'"]+$/g, '');
}

export function extractIocsFromText(text: string, source = 'local'): IocEntry[] {
  const candidates = new Map<string, IocEntry>();
  const patterns: Array<{ type: IocEntry['type']; regex: RegExp }> = [
    { type: 'url', regex: /\b(?:https?:\/\/|hxxps?:\/\/)[^\s<>"']+/gi },
    {
      type: 'email',
      regex: /\b[a-zA-Z0-9._%+-]+(?:@|\[@\]|\(@\))(?:[a-zA-Z0-9-]+(?:\.|\[\.\]|\(\.\)))+[A-Za-z]{2,}\b/g,
    },
    {
      type: 'ip',
      regex: /\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\.)){3}\d{1,3}\b/g,
    },
    {
      type: 'domain',
      regex: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]|\(\.\)))+[a-z]{2,63}\b/gi,
    },
    { type: 'hash', regex: /\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b/gi },
  ];

  for (const pattern of patterns) {
    pattern.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.regex.exec(text)) !== null) {
      const original = pattern.type === 'url' ? stripTrailingProse(match[0]) : match[0];
      const normalized = normalizeDefanged(original);
      const defanged = normalized !== original;
      let valid = false;
      let confidence: IocEntry['confidence'] = defanged ? 'medium' : 'high';

      switch (pattern.type) {
        case 'ip':
          valid = validIpv4(normalized);
          break;
        case 'domain': {
          const lowered = normalized.toLowerCase();
          valid = validDomain(lowered) && !lowered.includes('@') && !lowered.startsWith('http');
          if (!valid) continue;
          confidence = defanged ? 'medium' : 'low';
          break;
        }
        case 'url':
          valid = validUrl(normalized);
          break;
        case 'email':
          valid = validEmail(normalized);
          break;
        case 'hash':
          valid = validHash(normalized);
          break;
      }

      const key = `${pattern.type}:${normalized.toLowerCase()}`;
      candidates.set(key, {
        type: pattern.type,
        value: original,
        normalized,
        defanged,
        valid,
        confidence: valid ? confidence : 'low',
        source,
      });
    }
  }

  return Array.from(candidates.values()).sort((left, right) =>
    left.type.localeCompare(right.type) || left.normalized.localeCompare(right.normalized)
  );
}

export async function readFileBytes(file: File, signal?: AbortSignal) {
  abortIfNeeded(signal);
  if (file.size > LOCAL_ANALYSIS_MAX_FILE_BYTES) {
    throw new Error(`File exceeds maximum local analysis size of ${(LOCAL_ANALYSIS_MAX_FILE_BYTES / 1024 / 1024).toFixed(0)} MB.`);
  }
  const buffer = await file.arrayBuffer();
  abortIfNeeded(signal);
  return new Uint8Array(buffer);
}

function bytesToHex(bytes: Uint8Array, limit = bytes.length) {
  return Array.from(bytes.slice(0, limit), (byte) => byte.toString(16).padStart(2, '0')).join(' ');
}

function detectPlainText(bytes: Uint8Array) {
  if (!bytes.length) return false;
  const sample = bytes.slice(0, Math.min(bytes.length, 2048));
  let printable = 0;
  for (const byte of sample) {
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) printable += 1;
  }
  return printable / sample.length >= 0.9;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function digestHex(algorithm: AlgorithmIdentifier, bytes: Uint8Array) {
  if (algorithm === 'MD5') {
    return md5Bytes(bytes);
  }
  const digest = await crypto.subtle.digest(algorithm, toArrayBuffer(bytes));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function extractPrintableStrings(bytes: Uint8Array, minLength = 4, maxResults = 250) {
  const strings: string[] = [];
  const seen = new Set<string>();
  let current = '';
  for (const byte of bytes) {
    if (byte >= 32 && byte <= 126) current += String.fromCharCode(byte);
    else {
      if (current.length >= minLength && !seen.has(current)) {
        seen.add(current);
        strings.push(current);
      }
      current = '';
      if (strings.length >= maxResults) break;
    }
  }
  if (current.length >= minLength && strings.length < maxResults && !seen.has(current)) {
    seen.add(current);
    strings.push(current);
  }

  // Also scan UTF-16LE wide strings (common in Windows PE/Office/MSI binaries).
  if (strings.length < maxResults && bytes.length >= minLength * 2) {
    let wide = '';
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      const lo = bytes[i];
      const hi = bytes[i + 1];
      if (hi === 0 && lo >= 32 && lo <= 126) {
        wide += String.fromCharCode(lo);
      } else {
        if (wide.length >= minLength && !seen.has(wide)) {
          seen.add(wide);
          strings.push(wide);
          if (strings.length >= maxResults) break;
        }
        wide = '';
      }
    }
    if (wide.length >= minLength && strings.length < maxResults && !seen.has(wide)) {
      strings.push(wide);
    }
  }

  return strings;
}

function toMetadataRecord(metadata: unknown): Record<string, unknown> {
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) return {};
  return Object.fromEntries(
    Object.entries(metadata as Record<string, unknown>).filter(([, value]) =>
      value !== undefined && value !== null && value !== ''
    )
  );
}

function isExtensionConsistent(extension: string, detectedExtension: string, detectedMime: string): boolean {
  if (!extension || detectedExtension === 'unknown') return true;
  if (extension === detectedExtension) return true;
  const equivalents = EQUIVALENT_EXTENSIONS[extension];
  if (equivalents?.includes(detectedExtension)) return true;
  if (detectedMime === 'text/plain' && PLAIN_TEXT_EXTENSIONS.has(extension)) return true;
  return false;
}

function isMimeConsistent(declaredMime: string, detectedMime: string): boolean {
  if (declaredMime === 'unknown' || detectedMime === 'unknown') return true;
  if (declaredMime === detectedMime) return true;
  if (detectedMime === 'text/plain' && (declaredMime.startsWith('text/') || declaredMime === 'application/json' || declaredMime === 'application/javascript')) {
    return true;
  }
  return false;
}

export async function triageFile(
  file: File,
  signal?: AbortSignal
): Promise<FileTriageReport> {
  abortIfNeeded(signal);
  const bytes = await readFileBytes(file, signal);
  const extension = getFileExtension(file.name);
  const detected = await fileTypeFromBuffer(bytes);
  abortIfNeeded(signal);

  const metadata = toMetadataRecord(await exifr.parse(toArrayBuffer(bytes)).catch(() => ({})));
  const strings = extractPrintableStrings(bytes);
  const embeddedUrls = Array.from(
    new Set(
      strings.flatMap((value) =>
        extractIocsFromText(value, file.name)
          .filter((ioc) => ioc.type === 'url')
          .map((ioc) => ioc.normalized)
      )
    )
  );
  const iocs = extractIocsFromText(`${strings.join('\n')}\n${JSON.stringify(metadata)}`, file.name);

  const declaredMime = file.type || 'unknown';
  const textFallback = !detected && detectPlainText(bytes)
    ? { mime: extension === 'json' ? 'application/json' : 'text/plain', ext: extension === 'json' ? 'json' : 'txt' }
    : null;
  const detectedMime = detected?.mime || textFallback?.mime || 'unknown';
  const detectedExtension = detected?.ext || textFallback?.ext || 'unknown';
  const hashes = {
    sha256: await digestHex('SHA-256', bytes),
    sha1: await digestHex('SHA-1', bytes),
    md5: await digestHex('MD5', bytes),
  };

  return {
    fileName: file.name,
    fileSize: file.size,
    declaredMime,
    extension,
    detectedMime,
    detectedExtension,
    magicBytes: bytesToHex(bytes, 16),
    mimeMismatch: !isMimeConsistent(declaredMime, detectedMime),
    extensionMismatch: !isExtensionConsistent(extension, detectedExtension, detectedMime),
    hashes,
    entropy: Number(byteShannonEntropy(bytes).toFixed(2)),
    printableStrings: strings,
    metadata,
    embeddedUrls,
    iocs,
  };
}
