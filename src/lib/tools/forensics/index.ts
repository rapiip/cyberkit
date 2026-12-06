import type { Finding, ToolDefinition } from '../types';
import {
  extractIocsFromText,
  LOCAL_ANALYSIS_MAX_FILE_BYTES,
  triageFile,
} from '@/lib/security/local-analysis';
import { assertFile, optionalString } from '../validation';
import { enrichIocs, verdictStatus, type EnrichmentOutcome } from '../enrichment-client';

function triageSummaryItems(report: Awaited<ReturnType<typeof triageFile>>) {
  return [
    { label: 'Declared MIME', value: report.declaredMime, status: 'info' as const },
    { label: 'Detected MIME', value: report.detectedMime, status: report.detectedMime === 'unknown' ? 'warn' as const : 'pass' as const },
    { label: 'Extension', value: report.extension || 'none', status: 'info' as const },
    { label: 'Detected Extension', value: report.detectedExtension, status: 'info' as const },
    { label: 'Declared vs Magic', value: report.mimeMismatch ? 'Mismatch' : 'Consistent', status: report.mimeMismatch ? 'fail' as const : 'pass' as const },
    { label: 'Extension vs Magic', value: report.extensionMismatch ? 'Mismatch' : 'Consistent', status: report.extensionMismatch ? 'fail' as const : 'pass' as const },
    { label: 'SHA-256', value: report.hashes.sha256, status: 'info' as const },
    { label: 'SHA-1', value: report.hashes.sha1, status: 'info' as const },
    { label: 'MD5', value: report.hashes.md5, status: 'info' as const },
    { label: 'Entropy', value: String(report.entropy), status: report.entropy > 7.2 ? 'warn' as const : 'info' as const },
  ];
}

export const exifViewerTool: ToolDefinition = {
  id: 'exif-viewer', slug: 'exif-viewer', name: 'EXIF Metadata Viewer', category: 'forensics',
  description: 'Extract local file metadata, hashes, and EXIF details from images without uploading them.',
  shortDescription: 'Extract EXIF and file metadata from images',
  tags: ['exif', 'metadata', 'image', 'gps', 'forensics'], difficulty: 'beginner', executionType: 'client', isFeatured: false,
  persistHistory: false,
  inputs: [{ id: 'file', label: 'Image File', type: 'file', required: true, helperText: 'Processed locally in your browser. Maximum 15 MB.' }],
  execute: async (inputs, context) => {
    const file = assertFile(inputs.file, 'Image file', LOCAL_ANALYSIS_MAX_FILE_BYTES);
    context?.onProgress?.({ current: 1, total: 1, label: 'Reading image metadata' });
    const report = await triageFile(file, context?.signal);
    const metadataEntries = Object.entries(report.metadata);
    return {
      success: true,
      summary: metadataEntries.length ? `${metadataEntries.length} metadata field(s) extracted` : 'No EXIF metadata found',
      data: { report },
      rawOutput: [
        `File: ${report.fileName}`,
        `Declared MIME: ${report.declaredMime}`,
        `Detected MIME: ${report.detectedMime}`,
        `SHA-256: ${report.hashes.sha256}`,
        ...metadataEntries.map(([key, value]) => `${key}: ${String(value)}`),
      ].join('\n'),
      explanation: 'The file is processed locally. EXIF parsing uses exifr, type identification uses magic bytes, and hashes are derived in-browser.',
      items: [
        ...triageSummaryItems(report),
        { label: 'Metadata Fields', value: String(metadataEntries.length), status: metadataEntries.length ? 'pass' as const : 'info' as const },
      ],
    };
  },

};

export const fileSignatureTool: ToolDefinition = {
  id: 'file-signature', slug: 'file-signature', name: 'File Type & Signature Checker', category: 'forensics',
  description: 'Compare extension, declared MIME type, magic-byte detection, and integrity hashes for a local file.',
  shortDescription: 'Check file type, magic bytes, and hashes',
  tags: ['mime', 'magic', 'bytes', 'hex', 'file', 'type', 'forensics'],
  difficulty: 'intermediate', executionType: 'client', isFeatured: false,
  persistHistory: false,
  inputs: [{ id: 'file', label: 'File', type: 'file', required: true, helperText: 'Processed locally in your browser. Maximum 15 MB.' }],
  execute: async (inputs, context) => {
    const file = assertFile(inputs.file, 'File', LOCAL_ANALYSIS_MAX_FILE_BYTES);
    context?.onProgress?.({ current: 1, total: 1, label: 'Analyzing file type and signature' });
    const report = await triageFile(file, context?.signal);
    const mismatch = report.mimeMismatch || report.extensionMismatch;
    const findings: Finding[] = mismatch
      ? [
          {
            id: 'file-type-mismatch',
            title: 'File extension or declared MIME disagrees with magic bytes',
            severity: 'medium',
            confidence: 'high',
            evidence: `${report.fileName}: declared=${report.declaredMime} (.${report.extension || 'none'}), detected=${report.detectedMime} (.${report.detectedExtension}).`,
            remediation: 'Inspect the file contents before opening or trusting its claimed file type.',
            source: 'file-signature',
            references: ['https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload'],
          },
        ]
      : [];
    return {
      success: true,
      summary: mismatch
        ? `Type mismatch detected; magic bytes ${report.magicBytes}`
        : `Declared type matches file content; magic bytes ${report.magicBytes}`,
      data: { report },
      rawOutput: `File: ${report.fileName}\nDeclared MIME: ${report.declaredMime}\nDetected MIME: ${report.detectedMime}\nExtension: ${report.extension || 'none'}\nDetected Extension: ${report.detectedExtension}\nMagic Bytes: ${report.magicBytes}\nSHA-256: ${report.hashes.sha256}`,
      explanation: 'Detection compares the browser-declared MIME type, the filename extension, and magic-byte inspection via file-type. Mismatches often indicate renaming, malformed uploads, or masquerading content.',
      findings,
      items: [
        ...triageSummaryItems(report),
        { label: 'Magic Bytes', value: report.magicBytes, status: 'info' as const },
      ],
    };
  },
};

export const stringExtractorTool: ToolDefinition = {
  id: 'string-extractor', slug: 'string-extractor', name: 'String Extractor', category: 'forensics',
  description: 'Extract printable strings, embedded URLs, hashes, and other IOCs from local files.',
  shortDescription: 'Extract strings and embedded IOCs from files',
  tags: ['strings', 'extract', 'binary', 'forensics'], difficulty: 'intermediate', executionType: 'client', isFeatured: false,
  persistHistory: false,
  inputs: [
    { id: 'file', label: 'File', type: 'file', required: true, helperText: 'Processed locally in your browser. Maximum 15 MB.' },
  ],
  execute: async (inputs, context) => {
    const file = assertFile(inputs.file, 'File', LOCAL_ANALYSIS_MAX_FILE_BYTES);
    context?.onProgress?.({ current: 1, total: 1, label: 'Extracting printable strings' });
    const report = await triageFile(file, context?.signal);
    return {
      success: true,
      summary: `Found ${report.printableStrings.length} printable string(s) and ${report.iocs.length} IOC candidate(s)`,
      data: { report },
      rawOutput: [
        `File: ${report.fileName}`,
        `Embedded URLs: ${report.embeddedUrls.length}`,
        `IOC Candidates: ${report.iocs.length}`,
        '',
        ...report.printableStrings.slice(0, 120),
      ].join('\n'),
      explanation: 'Strings are extracted locally from printable ASCII ranges. The same local pass also surfaces embedded URLs and IOC candidates from strings and metadata.',
      items: [
        { label: 'Printable Strings', value: String(report.printableStrings.length), status: report.printableStrings.length ? 'info' as const : 'pass' as const },
        { label: 'Embedded URLs', value: String(report.embeddedUrls.length), status: report.embeddedUrls.length ? 'warn' as const : 'pass' as const },
        { label: 'IOC Candidates', value: String(report.iocs.length), status: report.iocs.length ? 'warn' as const : 'pass' as const },
        { label: 'Entropy', value: String(report.entropy), status: report.entropy > 7.2 ? 'warn' as const : 'info' as const },
      ],
    };
  },
};

export const iocExtractorTool: ToolDefinition = {
  id: 'ioc-extractor', slug: 'ioc-extractor', name: 'IOC Extractor', category: 'forensics',
  description: 'Extract and validate local IOC candidates from text or files, including defanged IPs, domains, URLs, emails, and hashes.',
  shortDescription: 'Extract and validate IOCs locally',
  tags: ['ioc', 'indicator', 'threat', 'ip', 'hash'], difficulty: 'intermediate', executionType: 'client', isFeatured: false,
  persistHistory: false,
  inputs: [
    { id: 'input', label: 'Text / Logs', type: 'textarea', placeholder: 'Paste logs, alert text, or decoded strings...' },
    { id: 'file', label: 'Optional File', type: 'file', helperText: 'Optional local file. Strings and metadata are scanned locally without upload.' },
    { id: 'enableEnrichment', label: 'Explicitly allow provider enrichment', type: 'checkbox', defaultValue: false, helperText: 'Disabled by default. When enabled, validated IP, domain, URL, and hash indicators are sent through the CyberKit backend to the configured reputation providers (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX, GreyNoise). Nothing is sent while this is off.' },
  ],
  execute: async (inputs, context) => {
    const pasted = optionalString(inputs.input).trim();
    const file = inputs.file instanceof File ? assertFile(inputs.file, 'Optional file', LOCAL_ANALYSIS_MAX_FILE_BYTES) : null;
    if (!pasted && !file) throw new Error('Provide text, a file, or both for IOC extraction.');

    context?.onProgress?.({ current: 1, total: file ? 2 : 1, label: 'Extracting IOC candidates' });
    const iocs = extractIocsFromText(pasted, 'pasted-input');
    let fileReport = null;
    if (file) {
      context?.onProgress?.({ current: 2, total: 2, label: 'Analyzing file strings and metadata' });
      fileReport = await triageFile(file, context?.signal);
      for (const ioc of fileReport.iocs) iocs.push(ioc);
    }

    const deduped = Array.from(new Map(iocs.map((ioc) => [`${ioc.type}:${ioc.normalized.toLowerCase()}`, ioc])).values());
    const validCount = deduped.filter((ioc) => ioc.valid).length;
    const enrichmentRequested = Boolean(inputs.enableEnrichment);

    let enrichment: EnrichmentOutcome | null = null;
    if (enrichmentRequested) {
      context?.onProgress?.({
        current: file ? 3 : 2,
        total: file ? 3 : 2,
        label: 'Querying configured reputation providers',
      });
      try {
        enrichment = await enrichIocs(deduped, context?.signal);
      } catch (error: unknown) {
        if (error instanceof Error && error.name === 'AbortError') throw error;
        enrichment = {
          performed: false,
          reason: error instanceof Error ? error.message : 'Enrichment request failed.',
          configuredProviders: [],
          results: [],
          skipped: 0,
        };
      }
    }

    const verdictCounts = { malicious: 0, suspicious: 0, harmless: 0, unknown: 0 };
    for (const result of enrichment?.results ?? []) verdictCounts[result.verdict] += 1;

    const enrichmentLines = enrichment?.performed
      ? [
          '',
          '--- Provider enrichment ---',
          `Providers: ${enrichment.configuredProviders.join(', ') || 'none'}`,
          ...enrichment.results.map((result) =>
            [
              `${result.type.toUpperCase()} ${result.value} => ${result.verdict.toUpperCase()}`,
              ...result.sources.map(
                (source) => `    - ${source.provider}: ${source.verdict} — ${source.error ?? source.detail}`
              ),
            ].join('\n')
          ),
          ...(enrichment.skipped > 0
            ? [`${enrichment.skipped} additional indicator(s) were not sent because of the per-request cap.`]
            : []),
        ]
      : enrichmentRequested
        ? ['', `--- Provider enrichment skipped: ${enrichment?.reason ?? 'unavailable'} ---`]
        : [];

    const enrichmentItems = enrichment?.performed
      ? [
          {
            label: 'Enrichment',
            value: `${enrichment.results.length} indicator(s) via ${enrichment.configuredProviders.join(', ') || 'no provider'}`,
            status: verdictCounts.malicious > 0 ? ('fail' as const) : verdictCounts.suspicious > 0 ? ('warn' as const) : ('pass' as const),
          },
          ...enrichment.results.map((result) => ({
            label: `${result.type.toUpperCase()} verdict`,
            value: `${result.value} — ${result.verdict}`,
            status: verdictStatus(result.verdict),
            details: result.sources.map((source) => `${source.provider}: ${source.error ?? source.detail}`).join(' | '),
          })),
        ]
      : [
          {
            label: 'Enrichment',
            value: enrichmentRequested ? (enrichment?.reason ?? 'Unavailable') : 'Local only',
            status: enrichmentRequested ? ('warn' as const) : ('pass' as const),
          },
        ];

    const findings: Finding[] = (enrichment?.results ?? [])
      .filter((entry) => entry.verdict === 'malicious' || entry.verdict === 'suspicious')
      .map((entry) => ({
        id: `ioc-${entry.type}-${entry.verdict}`,
        title: `Enriched ${entry.type.toUpperCase()} indicator flagged as ${entry.verdict}`,
        severity: entry.verdict === 'malicious' ? 'high' : 'medium',
        confidence: entry.verdict === 'malicious' ? 'medium' : 'low',
        evidence: `${entry.value} — ${entry.sources.map((s) => `${s.provider}: ${s.verdict}`).join(', ')}`,
        remediation: 'Correlate flagged indicators against endpoint/network telemetry before containment.',
        source: 'ioc-extractor',
        references: entry.sources.map((s) => s.reference).filter((ref): ref is string => Boolean(ref)),
      }));

    return {
      success: true,
      summary: `${deduped.length} IOC candidate(s), ${validCount} validated locally${
        enrichment?.performed
          ? `; ${enrichment.results.length} enriched (${verdictCounts.malicious} malicious, ${verdictCounts.suspicious} suspicious)`
          : enrichmentRequested
            ? '; provider enrichment unavailable'
            : ''
      }`,
      data: {
        iocs: deduped,
        fileReport,
        enrichmentRequested,
        enrichmentPerformed: Boolean(enrichment?.performed),
        enrichmentReason: enrichment?.performed ? undefined : enrichment?.reason,
        enrichmentProviders: enrichment?.configuredProviders ?? [],
        enrichment: enrichment?.results ?? [],
        enrichmentVerdictCounts: verdictCounts,
      },
      rawOutput: [
        deduped.length
          ? deduped
              .map((ioc) => `${ioc.type.toUpperCase()} [${ioc.confidence}] ${ioc.normalized}${ioc.defanged ? ' (defanged source)' : ''}`)
              .join('\n')
          : 'No IOCs found',
        ...enrichmentLines,
      ].join('\n'),
      explanation: enrichment?.performed
        ? 'Extraction and validation ran locally. Because you explicitly allowed enrichment, the validated IP, domain, URL, and hash indicators were sent to the configured reputation providers through the CyberKit backend, which hides your IP from those providers. Verdicts are provider opinions, not proof.'
        : enrichmentRequested
          ? `Local extraction and validation completed. Provider enrichment was requested but did not complete (${enrichment?.reason ?? 'unavailable'}).`
          : 'IOC extraction and validation completed locally. No provider enrichment was requested or performed.',
      findings,
      items: [
        { label: 'IOC Candidates', value: String(deduped.length), status: deduped.length ? 'warn' as const : 'pass' as const },
        { label: 'Validated', value: String(validCount), status: validCount ? 'pass' as const : 'info' as const },
        { label: 'Defanged Inputs', value: String(deduped.filter((ioc) => ioc.defanged).length), status: 'info' as const },
        ...enrichmentItems,
      ],
    };
  },
};

export const forensicsTools: ToolDefinition[] = [exifViewerTool, fileSignatureTool, stringExtractorTool, iocExtractorTool];
