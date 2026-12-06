'use client';

import { useMemo, useState } from 'react';
import { Check, CheckCheck, Copy, FileDigit, Fingerprint, ShieldAlert } from 'lucide-react';
import StatePanel from '@/components/ui/StatePanel';
import { compareHashValues, hashFileWithProgress, hashText, type HashAlgorithm } from '@/lib/security/hash';

const hashAlgorithms: HashAlgorithm[] = ['MD5', 'SHA-1', 'SHA-256', 'SHA-512'];

export default function HashWorkbenchPanel() {
  const [textInput, setTextInput] = useState('');
  const [algorithm, setAlgorithm] = useState<HashAlgorithm>('SHA-256');
  const [expectedHash, setExpectedHash] = useState('');
  const [textResult, setTextResult] = useState<{ hash: string; algorithm: HashAlgorithm } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [compareLeft, setCompareLeft] = useState('');
  const [compareRight, setCompareRight] = useState('');
  const [compareResult, setCompareResult] = useState<{ match: boolean; actual: string; expected: string } | null>(null);
  const [fileResult, setFileResult] = useState<Awaited<ReturnType<typeof hashFileWithProgress>> | null>(null);
  const [progressLabel, setProgressLabel] = useState('');
  const [error, setError] = useState('');

  const copyValue = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1500);
    } catch {
      // Ignore clipboard permission errors.
    }
  };

  // Recompute expected-hash match live whenever either textResult or expectedHash changes.
  const expectedMatch = useMemo(() => {
    if (!textResult || !expectedHash.trim()) return null;
    try {
      return compareHashValues(textResult.hash, expectedHash).match;
    } catch {
      return false;
    }
  }, [textResult, expectedHash]);

  const runTextHash = async () => {
    setError('');
    try {
      const hash = await hashText(algorithm, textInput);
      setTextResult({ hash, algorithm });
    } catch (hashError) {
      setTextResult(null);
      setError(hashError instanceof Error ? hashError.message : 'Text hash failed.');
    }
  };

  const runCompare = () => {
    setError('');
    try {
      setCompareResult(compareHashValues(compareLeft, compareRight));
    } catch (compareError) {
      setCompareResult(null);
      setError(compareError instanceof Error ? compareError.message : 'Hash comparison failed.');
    }
  };

  const runFileHash = async (file: File | null) => {
    if (!file) return;
    setError('');
    setProgressLabel('');
    try {
      const result = await hashFileWithProgress(file, (progress) => setProgressLabel(progress.label));
      setFileResult(result);
    } catch (fileError) {
      setFileResult(null);
      setError(fileError instanceof Error ? fileError.message : 'File hashing failed.');
    } finally {
      setProgressLabel('');
    }
  };

  return (
    <section className="glass-card p-5" aria-labelledby="hash-workbench-heading">
      <div className="mb-4">
        <h2 id="hash-workbench-heading" className="text-lg font-semibold">Hash &amp; Crypto Workbench</h2>
        <p className="mt-1 text-sm text-muted-foreground">
          Hash text or files, compare checksums, and verify expected values. MD5 and SHA-1 are marked legacy and should not be treated as strong security primitives.
        </p>
      </div>

      {error && (
        <div role="alert" className="mb-4 rounded-lg border border-status-fail/20 bg-status-fail/10 p-3 text-sm text-status-fail">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <form
          className="glass-card p-4"
          onSubmit={(event) => {
            event.preventDefault();
            void runTextHash();
          }}
        >
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Fingerprint size={16} /> Text Hash + Expected Verification
          </div>
          <label htmlFor="hash-text-input" className="mb-1.5 block text-xs text-muted-foreground">Text to hash</label>
          <textarea
            id="hash-text-input"
            value={textInput}
            onChange={(event) => setTextInput(event.target.value)}
            rows={5}
            className="input-cyber font-mono text-sm"
            placeholder="Enter text to hash..."
          />
          <div className="mt-3 grid grid-cols-1 gap-3">
            <div>
              <label htmlFor="hash-algorithm" className="mb-1.5 block text-xs text-muted-foreground">Algorithm</label>
              <select
                id="hash-algorithm"
                value={algorithm}
                onChange={(event) => setAlgorithm(event.target.value as HashAlgorithm)}
                className="input-cyber text-sm"
              >
                {hashAlgorithms.map((candidate) => (
                  <option key={candidate} value={candidate}>{candidate}</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="hash-expected" className="mb-1.5 block text-xs text-muted-foreground">Expected hash (optional)</label>
              <input
                id="hash-expected"
                value={expectedHash}
                onChange={(event) => setExpectedHash(event.target.value)}
                className="input-cyber text-sm"
                placeholder="Optional expected hash"
              />
            </div>
            <button type="submit" className="btn-cyber btn-primary btn-sm">
              Run text hash
            </button>
          </div>
          {textResult ? (
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">{textResult.algorithm} digest</span>
                <button
                  type="button"
                  onClick={() => void copyValue('text', textResult.hash)}
                  className="btn-cyber btn-ghost btn-sm"
                  aria-label="Copy computed hash"
                >
                  {copiedId === 'text' ? <Check size={12} className="text-cyber-green" /> : <Copy size={12} />}
                  {copiedId === 'text' ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="overflow-auto whitespace-pre-wrap rounded-lg bg-background p-3 font-mono" title={textResult.hash}>{textResult.hash}</pre>
              {expectedMatch !== null && (
                <p className={expectedMatch ? 'text-status-pass' : 'text-status-fail'}>
                  {expectedMatch ? 'Expected hash matched.' : 'Expected hash did not match.'}
                </p>
              )}
            </div>
          ) : null}
        </form>

        <form
          className="glass-card p-4"
          onSubmit={(event) => {
            event.preventDefault();
            runCompare();
          }}
        >
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <CheckCheck size={16} /> Checksum Comparison
          </div>
          <label htmlFor="hash-compare-left" className="mb-1.5 block text-xs text-muted-foreground">First hash value</label>
          <input
            id="hash-compare-left"
            value={compareLeft}
            onChange={(event) => setCompareLeft(event.target.value)}
            className="input-cyber text-sm"
            placeholder="First hash value"
          />
          <label htmlFor="hash-compare-right" className="mt-3 mb-1.5 block text-xs text-muted-foreground">Second hash value</label>
          <input
            id="hash-compare-right"
            value={compareRight}
            onChange={(event) => setCompareRight(event.target.value)}
            className="input-cyber text-sm"
            placeholder="Second hash value"
          />
          <button type="submit" className="btn-cyber btn-secondary btn-sm mt-3">
            Compare hashes
          </button>
          {compareResult ? (
            <div className="mt-3 text-sm">
              <p className={compareResult.match ? 'text-status-pass' : 'text-status-fail'}>
                {compareResult.match ? 'Hashes match.' : 'Hashes differ.'}
              </p>
              <p className="mt-2 break-all font-mono text-xs text-muted-foreground" title={compareResult.actual}>
                {compareResult.actual}
              </p>
            </div>
          ) : null}
        </form>

        <div className="glass-card p-4">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <FileDigit size={16} /> File Hashing
          </div>
          <label htmlFor="hash-file-input" className="mb-1.5 block text-xs text-muted-foreground">Choose a file to hash</label>
          <input
            id="hash-file-input"
            type="file"
            className="input-cyber text-sm"
            onChange={(event) => void runFileHash(event.target.files?.[0] || null)}
          />
          {progressLabel && (
            <p className="mt-3 text-xs text-muted-foreground" role="status" aria-live="polite">{progressLabel}</p>
          )}
          {fileResult ? (
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex items-center justify-between gap-2">
                <p className="text-muted-foreground">Chunked read path used: {fileResult.chunkCount} chunk(s)</p>
                <button
                  type="button"
                  onClick={() => void copyValue('file', fileResult.sha256)}
                  className="btn-cyber btn-ghost btn-sm"
                  aria-label="Copy SHA-256 hash"
                >
                  {copiedId === 'file' ? <Check size={12} className="text-cyber-green" /> : <Copy size={12} />}
                  {copiedId === 'file' ? 'Copied' : 'Copy SHA-256'}
                </button>
              </div>
              <pre className="overflow-auto whitespace-pre-wrap rounded-lg bg-background p-3 font-mono">
{`SHA-256: ${fileResult.sha256}
SHA-1 (legacy): ${fileResult.sha1}
SHA-512: ${fileResult.sha512}
MD5 (legacy): ${fileResult.md5}`}
              </pre>
            </div>
          ) : (
            <div className="mt-3">
              <StatePanel
                compact
                icon={<ShieldAlert size={18} />}
                title="No file hash yet"
                description="Choose a file to compute hashes with progress-friendly chunked reads."
              />
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
