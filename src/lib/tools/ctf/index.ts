import type { Finding, ToolDefinition } from '../types';
import { asString, errorResult, hasNestedQuantifier, optionalString } from '../validation';
import { executeTransformOperationToBytes, formatTransformOutput } from '@/lib/tools/transforms/engine';

export const xorHelperTool: ToolDefinition = {
  id: 'xor-helper', slug: 'xor-helper', name: 'XOR Helper', category: 'ctf',
  description: 'XOR text or hex data with a key. Supports single-byte and multi-byte XOR operations common in CTF challenges.',
  shortDescription: 'XOR encode/decode data with a key',
  tags: ['xor', 'cipher', 'ctf', 'crypto', 'key'], difficulty: 'intermediate', executionType: 'client', isFeatured: false,
  inputs: [
    { id: 'input', label: 'Input', type: 'textarea', placeholder: 'Enter text or hex...', required: true },
    { id: 'key', label: 'XOR Key', type: 'text', placeholder: 'Key (text or hex like 0x41)', required: true },
    { id: 'inputFormat', label: 'Input Format', type: 'select', defaultValue: 'text', options: [{ label: 'Text', value: 'text' }, { label: 'Hex', value: 'hex' }] },
    { id: 'outputFormat', label: 'Output Format', type: 'select', defaultValue: 'text', options: [{ label: 'Text', value: 'text' }, { label: 'Hex', value: 'hex' }] },
  ],
  execute: async (inputs) => {
    const inputStr = asString(inputs.input, 'Input');
    const keyStr = asString(inputs.key, 'XOR key', 2048);
    const inFmt = optionalString(inputs.inputFormat, 'text');
    const outFmt = optionalString(inputs.outputFormat, 'text');
    try {
      const outBytes = executeTransformOperationToBytes(
        'xor-text',
        new TextEncoder().encode(inputStr),
        { xorKey: keyStr, xorInputFormat: inFmt === 'hex' ? 'hex' : 'text' }
      );
      if (outFmt === 'hex') {
        const hex = formatTransformOutput(outBytes, 'hex');
        return { success: true, summary: 'XOR operation complete', data: { result: hex, outputFormat: 'hex' }, rawOutput: hex };
      }
      let text: string;
      let binaryFallback = false;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(outBytes);
      } catch {
        text = formatTransformOutput(outBytes, 'hex');
        binaryFallback = true;
      }
      return {
        success: true,
        summary: binaryFallback
          ? 'XOR produced non-UTF-8 bytes — shown as hex'
          : 'XOR operation complete',
        data: { result: text, outputFormat: binaryFallback ? 'hex' : 'text' },
        rawOutput: text,
      };
    } catch (error) {
      return errorResult(error);
    }
  },
};

export const regexTesterTool: ToolDefinition = {
  id: 'regex-tester', slug: 'regex-tester', name: 'Regex Tester', category: 'ctf',
  description: 'Test regular expressions against input text. View matches, groups, and match positions in real-time.',
  shortDescription: 'Test and debug regular expressions',
  tags: ['regex', 'regexp', 'pattern', 'test', 'match'], difficulty: 'intermediate', executionType: 'client', isFeatured: false,
  inputs: [
    { id: 'pattern', label: 'Regex Pattern', type: 'text', placeholder: '\\b[A-Z]\\w+', required: true },
    { id: 'flags', label: 'Flags', type: 'text', placeholder: 'gi', defaultValue: 'g' },
    { id: 'input', label: 'Test String', type: 'textarea', placeholder: 'Enter text to test against...', required: true },
  ],
  execute: async (inputs) => {
    const pattern = asString(inputs.pattern, 'Regex pattern', 500);
    const flags = optionalString(inputs.flags, 'g');
    const input = asString(inputs.input, 'Test string', 50_000);
    try {
      if (!/^[dgimsuvy]*$/.test(flags)) throw new Error('Invalid regex flags. Use JavaScript flags such as g, i, m, s, u, v, y, or d.');
      const warnings: string[] = [];
      const findings: Finding[] = [];
      if (hasNestedQuantifier(pattern)) {
        const warning = 'Pattern contains nested or ambiguous quantifiers and may be vulnerable to catastrophic backtracking (ReDoS) on large input.';
        warnings.push(warning);
        findings.push({
          id: 'regex-catastrophic-backtracking',
          title: 'Potential ReDoS pattern detected',
          severity: 'medium',
          confidence: 'medium',
          evidence: `Pattern /${pattern}/${flags} contains nested or overlapping quantified expressions.`,
          remediation: 'Refactor nested quantifiers into linear-time expressions or bounded repetitions before using this regex on untrusted input.',
          source: 'regex-tester',
          references: ['https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS'],
        });
      }
      const regex = new RegExp(pattern, flags);
      const matches: { match: string; index: number; captures: Array<string | undefined>; groups?: Record<string, string> }[] = [];
      let m: RegExpExecArray | null;
      let capped = false;
      if (flags.includes('g') || flags.includes('y')) {
        while ((m = regex.exec(input)) !== null) {
          if (matches.length === 300) {
            capped = true;
            break;
          }
          matches.push({ match: m[0], index: m.index, captures: m.slice(1), groups: m.groups });
          if (m[0] === '') {
            if (regex.lastIndex >= input.length) break;
            regex.lastIndex += 1;
          }
        }
      } else {
        m = regex.exec(input);
        if (m) matches.push({ match: m[0], index: m.index, captures: m.slice(1), groups: m.groups });
      }
      const formatMatchGroups = (entry: (typeof matches)[number]) => {
        const parts: string[] = [];
        if (entry.captures.length > 0) {
          parts.push(`groups=[${entry.captures.map((val) => (val === undefined ? 'undefined' : JSON.stringify(val))).join(', ')}]`);
        }
        if (entry.groups && Object.keys(entry.groups).length > 0) {
          parts.push(`named=${JSON.stringify(entry.groups)}`);
        }
        return parts.join(' ');
      };
      const raw = `${warnings.map((warning) => `Warning: ${warning}`).join('\n')}${warnings.length ? '\n\n' : ''}${
        matches.length
          ? matches
              .map((entry, i) => {
                const detail = formatMatchGroups(entry);
                return `Match ${i + 1}: "${entry.match}" at index ${entry.index}${detail ? ` (${detail})` : ''}`;
              })
              .join('\n')
          : 'No matches'
      }`;
      return {
        success: true,
        summary: `${capped ? '300+ (capped)' : matches.length} match(es) found${warnings.length ? ' with warning' : ''}`,
        data: { matches, pattern, flags, warnings },
        rawOutput: raw,
        findings,
        items: [
          ...warnings.map((warning) => ({ label: 'Warning', value: warning, status: 'warn' as const })),
          ...matches.map((entry, i) => {
            const detail = formatMatchGroups(entry);
            return {
              label: `Match ${i + 1}`,
              value: `"${entry.match}" at index ${entry.index}`,
              status: 'pass' as const,
              ...(detail ? { details: detail } : {}),
            };
          }),
        ],
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Invalid regex';
      return { success: false, summary: `Invalid regex: ${message}`, data: {}, rawOutput: `Error: ${message}` };
    }
  },

};

export const ctfTools: ToolDefinition[] = [xorHelperTool, regexTesterTool];
