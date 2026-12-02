import type { ToolDefinition } from '../types';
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
        outFmt === 'hex' ? 'xor-hex' : 'xor-text',
        new TextEncoder().encode(inputStr),
        { xorKey: keyStr, xorInputFormat: inFmt === 'hex' ? 'hex' : 'text' }
      );
      if (outFmt === 'hex') {
        const hex = formatTransformOutput(outBytes, 'hex');
        return { success: true, summary: 'XOR operation complete', data: { result: hex }, rawOutput: hex };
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
      if (hasNestedQuantifier(pattern)) {
        warnings.push('Pattern contains nested quantifiers and may be vulnerable to catastrophic backtracking on large input.');
      }
      const regex = new RegExp(pattern, flags);
      const matches: { match: string; index: number; groups?: Record<string, string> }[] = [];
      let m;
      let capped = false;
      if (flags.includes('g')) {
        while ((m = regex.exec(input)) !== null) {
          if (matches.length === 300) {
            capped = true;
            break;
          }
          matches.push({ match: m[0], index: m.index, groups: m.groups });
          if (!m[0]) break; // prevent infinite loop on zero-length matches
        }
      } else {
        m = regex.exec(input);
        if (m) matches.push({ match: m[0], index: m.index, groups: m.groups });
      }
      const raw = `${warnings.map((warning) => `Warning: ${warning}`).join('\n')}${warnings.length ? '\n\n' : ''}${
        matches.length ? matches.map((m, i) => `Match ${i + 1}: "${m.match}" at index ${m.index}`).join('\n') : 'No matches'
      }`;
      return {
        success: true,
        summary: `${capped ? '300+ (capped)' : matches.length} match(es) found${warnings.length ? ' with warning' : ''}`,
        data: { matches, pattern, flags, warnings },
        rawOutput: raw,
        items: [
          ...warnings.map((warning) => ({ label: 'Warning', value: warning, status: 'warn' as const })),
          ...matches.map((match, i) => ({ label: `Match ${i + 1}`, value: `"${match.match}" at index ${match.index}`, status: 'pass' as const })),
        ],
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Invalid regex';
      return { success: false, summary: `Invalid regex: ${message}`, data: {}, rawOutput: `Error: ${message}` };
    }
  },

};

export const ctfTools: ToolDefinition[] = [xorHelperTool, regexTesterTool];
