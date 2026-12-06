export interface ParsedTag {
  name: string;
  attributes: Record<string, string>;
}

const MAX_TAG_COUNT = 10_000;

function isAsciiLetter(code: number) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isTagNameChar(code: number) {
  return isAsciiLetter(code) || (code >= 48 && code <= 57) || code === 45 || code === 58 || code === 95;
}

function isAttrNameChar(code: number) {
  return isTagNameChar(code) || code === 46;
}

function isWhitespace(code: number) {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

/**
 * Linear-time O(N) HTML start-tag scanner.
 *
 * Replaces regex tag parsing (which suffered quadratic backtracking on
 * unclosed `<a "` inputs) and skips HTML comments (`<!-- ... -->`) plus raw
 * `<script>` / `<style>` bodies so JavaScript strings cannot trigger false
 * mixed-content or resource-inventory findings.
 */
export function parseHtmlTags(body: string): ParsedTag[] {
  const tags: ParsedTag[] = [];
  const length = body.length;
  let index = 0;

  while (index < length && tags.length < MAX_TAG_COUNT) {
    const lt = body.indexOf('<', index);
    if (lt === -1) break;
    index = lt + 1;
    if (index >= length) break;

    // Skip HTML comments <!-- ... -->
    if (body.startsWith('!--', index)) {
      const commentEnd = body.indexOf('-->', index + 3);
      if (commentEnd === -1) break;
      index = commentEnd + 3;
      continue;
    }

    // Skip closing tags, doctypes, and processing instructions
    const firstCode = body.charCodeAt(index);
    if (!isAsciiLetter(firstCode)) {
      continue;
    }

    const nameStart = index;
    while (index < length && isTagNameChar(body.charCodeAt(index))) {
      index += 1;
    }
    const tagName = body.slice(nameStart, index).toLowerCase();
    const attributes: Record<string, string> = Object.create(null);

    let closed = false;
    while (index < length) {
      while (index < length && isWhitespace(body.charCodeAt(index))) index += 1;
      if (index >= length) break;

      const ch = body.charCodeAt(index);
      if (ch === 62) {
        // '>'
        index += 1;
        closed = true;
        break;
      }
      if (ch === 47 && index + 1 < length && body.charCodeAt(index + 1) === 62) {
        // '/>'
        index += 2;
        closed = true;
        break;
      }
      if (ch === 47) {
        index += 1;
        continue;
      }

      const attrStart = index;
      while (index < length && isAttrNameChar(body.charCodeAt(index))) {
        index += 1;
      }
      if (index === attrStart) {
        // Skip unexpected character inside tag to guarantee linear forward progress.
        index += 1;
        continue;
      }
      const attrName = body.slice(attrStart, index).toLowerCase();
      while (index < length && isWhitespace(body.charCodeAt(index))) index += 1;

      let attrValue = '';
      if (index < length && body.charCodeAt(index) === 61) {
        // '='
        index += 1;
        while (index < length && isWhitespace(body.charCodeAt(index))) index += 1;
        if (index < length) {
          const quote = body.charCodeAt(index);
          if (quote === 34 || quote === 39) {
            // '"' or "'"
            index += 1;
            const valueStart = index;
            const closeQuote = body.indexOf(quote === 34 ? '"' : "'", index);
            if (closeQuote === -1) {
              // Unclosed quote: do not backtrack; stop parsing this malformed tag.
              index = length;
              break;
            }
            attrValue = body.slice(valueStart, closeQuote);
            index = closeQuote + 1;
          } else {
            const valueStart = index;
            while (index < length) {
              const vc = body.charCodeAt(index);
              if (isWhitespace(vc) || vc === 62) break;
              index += 1;
            }
            attrValue = body.slice(valueStart, index);
          }
        }
      }

      if (!(attrName in attributes)) {
        attributes[attrName] = attrValue;
      }
    }

    if (!closed) break;
    tags.push({ name: tagName, attributes });

    // Skip raw text bodies of <script> and <style> so string literals inside
    // code are never misread as HTML tags.
    if (tagName === 'script' || tagName === 'style') {
      const closingPattern = tagName === 'script' ? /<\/script\s*>/gi : /<\/style\s*>/gi;
      closingPattern.lastIndex = index;
      const closeMatch = closingPattern.exec(body);
      if (!closeMatch) break;
      index = closeMatch.index + closeMatch[0].length;
    }
  }

  return tags;
}

const NON_HTTP_URL = /^(?:data|blob|javascript|mailto|tel|about|file):/i;

/** Resolves a reference against the page URL, including protocol-relative ones. */
function resolveHttpReference(value: string | undefined, baseUrl: string) {
  const trimmed = (value ?? '').trim();
  if (!trimmed || trimmed.startsWith('#') || NON_HTTP_URL.test(trimmed)) return null;
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null;
    resolved.hash = '';
    return resolved;
  } catch {
    return null;
  }
}

function srcsetCandidates(value: string) {
  return value
    .split(',')
    .map((entry) => entry.trim().split(/\s+/)[0])
    .filter(Boolean);
}

const RESOURCE_ATTRIBUTES: Record<string, readonly string[]> = {
  script: ['src'],
  link: ['href'],
  img: ['src', 'srcset'],
  source: ['src', 'srcset'],
  iframe: ['src'],
  frame: ['src'],
  video: ['src', 'poster'],
  audio: ['src'],
  track: ['src'],
  embed: ['src'],
  object: ['data'],
  form: ['action'],
};

const RESOURCE_LINK_RELS = new Set([
  'stylesheet',
  'preload',
  'modulepreload',
  'prefetch',
  'prerender',
  'manifest',
  'icon',
  'apple-touch-icon',
  'mask-icon',
]);

interface SriEntry {
  kind: 'script' | 'stylesheet';
  url: string;
  hasIntegrity: boolean;
  crossorigin: boolean;
}

export interface HtmlAnalysis {
  origins: string[];
  iframeOrigins: string[];
  scripts: string[];
  stylesheets: string[];
  images: string[];
  forms: string[];
  insecureReferences: string[];
  insecureForms: string[];
  inlineScripts: number;
  sri: { covered: number; eligible: number; missing: string[] };
  generator: string | null;
  sourceMaps: string[];
}

function hasSriHash(attributes: Record<string, string>) {
  return (attributes.integrity ?? '').trim().length > 0;
}

function extractSourceMaps(body: string): string[] {
  const found: string[] = [];
  const push = (candidate: string) => {
    const cleaned = candidate.trim().slice(0, 300);
    if (cleaned && !found.includes(cleaned)) found.push(cleaned);
  };

  for (const match of body.matchAll(/sourceMappingURL\s*=\s*([^\s"'<>]+)/gi)) {
    push(match[1]);
    if (found.length >= 5) return found;
  }
  for (const match of body.matchAll(/["']([^"'\s<>]+\.map(?:\?[^"'\s<>]*)?)["']/gi)) {
    push(match[1]);
    if (found.length >= 5) return found;
  }
  return found;
}

/**
 * Passive resource inventory for a single retrieved document.
 */
export function analyzeHtmlDocument(body: string, pageUrl: string): HtmlAnalysis {
  const pageOrigin = new URL(pageUrl).origin;
  const tags = parseHtmlTags(body);
  const origins = new Set<string>();
  const iframeOrigins = new Set<string>();
  const scripts: string[] = [];
  const stylesheets: string[] = [];
  const images: string[] = [];
  const forms: string[] = [];
  const insecureReferences: string[] = [];
  const insecureForms: string[] = [];
  const sriEntries: SriEntry[] = [];
  let inlineScripts = 0;
  let generator: string | null = null;

  const push = (list: string[], value: string) => {
    if (!list.includes(value)) list.push(value);
  };

  for (const tag of tags) {
    const attributes = tag.attributes;
    if (tag.name === 'script' && !('src' in attributes)) inlineScripts += 1;
    if (tag.name === 'meta' && (attributes.name || '').trim().toLowerCase() === 'generator' && !generator) {
      generator = (attributes.content || '').trim().slice(0, 120) || null;
    }

    const attributeNames = RESOURCE_ATTRIBUTES[tag.name];
    if (!attributeNames) continue;

    const relTokens =
      tag.name === 'link'
        ? new Set((attributes.rel || '').toLowerCase().split(/\s+/).filter(Boolean))
        : null;
    if (relTokens && ![...relTokens].some((rel) => RESOURCE_LINK_RELS.has(rel))) continue;

    for (const attribute of attributeNames) {
      const rawValue = attributes[attribute];
      if (rawValue === undefined) continue;
      const candidates = attribute === 'srcset' ? srcsetCandidates(rawValue) : [rawValue];
      for (const candidate of candidates) {
        const resolved = resolveHttpReference(candidate, pageUrl);
        if (!resolved) continue;
        const url = resolved.toString();
        const external = resolved.origin !== pageOrigin;
        if (external) origins.add(resolved.origin);
        if (resolved.protocol === 'http:' && tag.name !== 'form') push(insecureReferences, url);
        if (tag.name === 'script' && external) push(scripts, url);
        if (tag.name === 'iframe' && external) iframeOrigins.add(resolved.origin);
        if (tag.name === 'link' && attribute === 'href' && relTokens?.has('stylesheet')) push(stylesheets, url);
        if (tag.name === 'img' && attribute === 'src') push(images, url);
        if (tag.name === 'form' && attribute === 'action') {
          push(forms, url);
          if (resolved.protocol === 'http:') push(insecureForms, url);
        }
      }
    }
  }

  for (const tag of tags) {
    const isScript = tag.name === 'script';
    const isStylesheet =
      tag.name === 'link' &&
      (tag.attributes.rel || '').toLowerCase().split(/\s+/).includes('stylesheet');
    if (!isScript && !isStylesheet) continue;
    const resolved = resolveHttpReference(isScript ? tag.attributes.src : tag.attributes.href, pageUrl);
    if (!resolved || resolved.origin === pageOrigin) continue;
    sriEntries.push({
      kind: isScript ? 'script' : 'stylesheet',
      url: resolved.toString(),
      hasIntegrity: hasSriHash(tag.attributes),
      crossorigin: 'crossorigin' in tag.attributes,
    });
  }

  const missing = sriEntries.filter((entry) => !entry.hasIntegrity).map((entry) => entry.url);
  return {
    origins: [...origins].slice(0, 40),
    iframeOrigins: [...iframeOrigins].slice(0, 20),
    scripts: scripts.slice(0, 25),
    stylesheets: stylesheets.slice(0, 25),
    images: images.slice(0, 25),
    forms: forms.slice(0, 15),
    insecureReferences: insecureReferences.slice(0, 25),
    insecureForms: insecureForms.slice(0, 10),
    inlineScripts,
    sri: {
      covered: sriEntries.length - missing.length,
      eligible: sriEntries.length,
      missing: missing.slice(0, 10),
    },
    generator,
    sourceMaps: extractSourceMaps(body),
  };
}
