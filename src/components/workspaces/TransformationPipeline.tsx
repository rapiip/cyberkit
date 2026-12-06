'use client';

import { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { ArrowDown, ArrowLeftRight, ArrowUp, Check, Copy, Plus, RotateCcw, Save, Trash2, WandSparkles } from 'lucide-react';
import StatePanel from '@/components/ui/StatePanel';
import {
  executeTransformPipelineWithEncodings,
  listTransformEncodings,
  listTransformOperations,
  suggestTransformOperations,
  type TransformEncoding,
  type TransformOperationId,
  type TransformStep,
} from '@/lib/tools/transforms/engine';
import {
  getPipelineRecipesSnapshot,
  getServerPipelineRecipesSnapshot,
  invalidatePipelineRecipes,
  subscribePipelineRecipes,
  writePipelineRecipes,
} from '@/lib/store/pipeline-recipes';

interface TransformationPipelineProps {
  workspaceId: 'data-transformation' | 'ctf-decoder-workbench';
}

const dataTransformationOperations = new Set<TransformOperationId>([
  'base64-encode',
  'base64-decode',
  'base64url-encode',
  'base64url-decode',
  'url-encode',
  'url-decode',
  'url-encode-component',
  'url-decode-component',
  'html-encode',
  'html-decode',
  'hex-encode',
  'hex-decode',
  'binary-encode',
  'binary-decode',
  'unicode-encode',
  'unicode-decode',
]);

const ctfOperations = new Set<TransformOperationId>([
  'rot13',
  'caesar-encrypt',
  'caesar-decrypt',
  'morse-encode',
  'morse-decode',
  'xor-text',
  'xor-hex',
  'base64-decode',
  'hex-decode',
  'binary-decode',
  'unicode-decode',
]);

function createStep(operationId: TransformOperationId): TransformStep {
  return {
    id: crypto.randomUUID(),
    operationId,
    enabled: true,
    options: {
      shift: 3,
      separator: ' ',
      xorKey: '0x41',
      xorInputFormat: 'text',
    },
  };
}

export default function TransformationPipeline({ workspaceId }: TransformationPipelineProps) {
  const [input, setInput] = useState('');
  const [steps, setSteps] = useState<TransformStep[]>([]);
  const [history, setHistory] = useState<TransformStep[][]>([]);
  const [selectedOperation, setSelectedOperation] = useState<TransformOperationId>('base64-decode');
  const [inputEncoding, setInputEncoding] = useState<TransformEncoding>('utf8');
  const [outputEncoding, setOutputEncoding] = useState<TransformEncoding>('utf8');
  const [result, setResult] = useState<{ output: string; history: Array<{ step: TransformStep; output: string }> } | null>(null);
  const [error, setError] = useState('');
  const [running, setRunning] = useState(false);
  const [copiedOutput, setCopiedOutput] = useState(false);
  const [saveOpen, setSaveOpen] = useState(false);
  const [recipeName, setRecipeName] = useState('');

  const operations = useMemo(() => {
    const allowed = workspaceId === 'data-transformation' ? dataTransformationOperations : ctfOperations;
    return listTransformOperations().filter((operation) => allowed.has(operation.id));
  }, [workspaceId]);

  const effectiveSelectedOperation: TransformOperationId = operations.some((op) => op.id === selectedOperation)
    ? selectedOperation
    : operations[0]?.id ?? 'base64-decode';

  // Recipes are an external store, so they are read with useSyncExternalStore:
  // hydration matches the prerendered markup, then the stored list appears.
  const recipes = useSyncExternalStore(
    subscribePipelineRecipes,
    () => getPipelineRecipesSnapshot(workspaceId),
    getServerPipelineRecipesSnapshot,
  );

  useEffect(() => {
    const syncAcrossTabs = (event: StorageEvent) => {
      if (!event.key || !event.key.startsWith('cyberkit:pipeline-recipes:')) return;
      invalidatePipelineRecipes();
    };
    window.addEventListener('storage', syncAcrossTabs);
    return () => window.removeEventListener('storage', syncAcrossTabs);
  }, []);

  const suggestions = useMemo(
    () => suggestTransformOperations(input).filter((suggestion) =>
      operations.some((operation) => operation.id === suggestion.operationId)
    ),
    [input, operations]
  );
  const encodings = listTransformEncodings();

  const pushHistory = (nextSteps: TransformStep[]) => {
    setHistory((current) => [...current.slice(-19), steps]);
    setSteps(nextSteps);
  };

  /**
   * Option tweaks (shift, XOR key, input format) are continuous edits, so they
   * mutate the current step list without recording an undo entry. Otherwise a
   * single typed key would consume the entire history buffer.
   */
  const updateStepOptions = (stepId: string, options: Partial<NonNullable<TransformStep['options']>>) => {
    setSteps((current) =>
      current.map((candidate) =>
        candidate.id === stepId
          ? { ...candidate, options: { ...candidate.options, ...options } }
          : candidate
      )
    );
  };

  const runPipeline = () => {
    setError('');
    setRunning(true);
    try {
      setResult(executeTransformPipelineWithEncodings(input, steps, inputEncoding, outputEncoding));
    } catch (pipelineError) {
      setResult(null);
      setError(pipelineError instanceof Error ? pipelineError.message : 'Pipeline execution failed.');
    } finally {
      setRunning(false);
    }
  };

  const saveRecipe = () => {
    if (!recipeName.trim()) return;
    const nextRecipes = [...recipes, { id: crypto.randomUUID(), name: recipeName.trim(), steps }];
    const write = writePipelineRecipes(workspaceId, nextRecipes);
    setError(
      write.persisted
        ? ''
        : write.message
          ? `Recipe kept for this session only: ${write.message}`
          : 'Recipe kept for this session only.'
    );
    setRecipeName('');
    setSaveOpen(false);
  };

  const deleteRecipe = (recipeId: string) => {
    const nextRecipes = recipes.filter((recipe) => recipe.id !== recipeId);
    writePipelineRecipes(workspaceId, nextRecipes);
  };

  const copyOutput = async () => {
    if (!result?.output) return;
    try {
      await navigator.clipboard.writeText(result.output);
      setCopiedOutput(true);
      window.setTimeout(() => setCopiedOutput(false), 1500);
    } catch {
      // Ignore clipboard denial.
    }
  };

  return (
    <section className="glass-card p-5" aria-labelledby={`${workspaceId}-pipeline-heading`}>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id={`${workspaceId}-pipeline-heading`} className="text-lg font-semibold">
            {workspaceId === 'data-transformation' ? 'Transformation Pipeline' : 'CTF Pipeline'}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Build multi-step recipes with reorder, enable or disable, undo, and saved recipes. Suggestions are heuristic only.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={runPipeline} className="btn-cyber btn-primary btn-sm disabled:opacity-50 disabled:cursor-not-allowed" disabled={running || !steps.length} aria-busy={running}>
            {running ? (
              <>
                <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" />
                Running...
              </>
            ) : (
              <>
                <WandSparkles size={14} /> Run pipeline
              </>
            )}
          </button>
          <button type="button" onClick={() => setSaveOpen((value) => !value)} className="btn-cyber btn-ghost btn-sm" disabled={!steps.length} aria-expanded={saveOpen}>
            <Save size={14} /> Save recipe
          </button>
          <button
            type="button"
            onClick={() => {
              const previous = history.at(-1);
              if (!previous) return;
              setHistory((current) => current.slice(0, -1));
              setSteps(previous);
            }}
            className="btn-cyber btn-ghost btn-sm"
            disabled={!history.length}
          >
            <RotateCcw size={14} /> Undo
          </button>
        </div>
        {saveOpen && (
          <div className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center" role="group" aria-label="Save recipe">
            <input
              type="text"
              value={recipeName}
              onChange={(event) => setRecipeName(event.target.value)}
              placeholder="Recipe name"
              className="input-cyber text-sm sm:max-w-xs"
              aria-label="Recipe name"
              onKeyDown={(event) => event.key === 'Enter' && saveRecipe()}
              autoFocus
            />
            <div className="flex gap-2">
              <button type="button" onClick={saveRecipe} className="btn-cyber btn-primary btn-sm" disabled={!recipeName.trim()}>
                Save
              </button>
              <button type="button" onClick={() => { setSaveOpen(false); setRecipeName(''); }} className="btn-cyber btn-ghost btn-sm">
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="space-y-4">
          <div>
            <label htmlFor="pipeline-input" className="mb-1.5 block text-xs text-muted-foreground">Input</label>
            <textarea
              id="pipeline-input"
              value={input}
              onChange={(event) => setInput(event.target.value)}
              rows={6}
              className="input-cyber font-mono text-sm"
              placeholder="Paste payload, bytes, or encoded text..."
            />
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="pipeline-input-encoding" className="mb-1.5 block text-xs text-muted-foreground">Input encoding</label>
              <select
                id="pipeline-input-encoding"
                value={inputEncoding}
                onChange={(event) => setInputEncoding(event.target.value as TransformEncoding)}
                className="input-cyber text-sm"
              >
                {encodings.map((encoding) => (
                  <option key={encoding.id} value={encoding.id}>
                    {encoding.label}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="pipeline-output-encoding" className="mb-1.5 block text-xs text-muted-foreground">Output encoding</label>
              <select
                id="pipeline-output-encoding"
                value={outputEncoding}
                onChange={(event) => setOutputEncoding(event.target.value as TransformEncoding)}
                className="input-cyber text-sm"
              >
                {encodings.map((encoding) => (
                  <option key={encoding.id} value={encoding.id}>
                    {encoding.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {suggestions.length > 0 && (
            <div className="rounded-lg border border-cyber-cyan/20 bg-cyber-cyan/5 p-3">
              <p className="text-xs font-semibold uppercase tracking-wider text-cyber-cyan">Suggestions</p>
              <div className="mt-2 flex flex-wrap gap-2">
                {suggestions.map((suggestion) => (
                  <button
                    key={`${suggestion.operationId}-${suggestion.reason}`}
                    type="button"
                    onClick={() => pushHistory([...steps, createStep(suggestion.operationId)])}
                    className="rounded-full border border-cyber-cyan/20 bg-surface px-3 py-1 text-xs"
                  >
                    {suggestion.operationId} ({suggestion.confidence})
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="rounded-lg border border-border bg-surface p-3">
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-0 flex-1">
                <label htmlFor="pipeline-add-step" className="mb-1.5 block text-xs text-muted-foreground">Add step</label>
                <select
                  id="pipeline-add-step"
                  value={effectiveSelectedOperation}
                  onChange={(event) => setSelectedOperation(event.target.value as TransformOperationId)}
                  className="input-cyber text-sm"
                >
                  {operations.map((operation) => (
                    <option key={operation.id} value={operation.id}>
                      {operation.label}
                    </option>
                  ))}
                </select>
              </div>
              <button
                type="button"
                onClick={() => pushHistory([...steps, createStep(effectiveSelectedOperation)])}
                className="btn-cyber btn-secondary btn-sm"
              >
                <Plus size={14} /> Add
              </button>
            </div>
          </div>

          <div className="space-y-3">
            {steps.length === 0 ? (
              <StatePanel
                compact
                icon={<WandSparkles size={18} />}
                title="No pipeline steps"
                description="Add one or more operations to compose a workflow."
              />
            ) : (
              steps.map((step, index) => (
                <div key={step.id} className="rounded-lg border border-border bg-surface p-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <p className="text-sm font-medium">{index + 1}. {step.operationId}</p>
                      <label htmlFor={`step-enabled-${step.id}`} className="mt-1 flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                        <input
                          id={`step-enabled-${step.id}`}
                          type="checkbox"
                          className="h-4 w-4 rounded border-border accent-cyber-cyan"
                          checked={step.enabled}
                          onChange={(event) =>
                            pushHistory(steps.map((candidate) =>
                              candidate.id === step.id ? { ...candidate, enabled: event.target.checked } : candidate
                            ))
                          }
                        />
                        Enabled
                      </label>
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        disabled={index === 0}
                        onClick={() => index > 0 && pushHistory(steps.map((item, itemIndex, list) => {
                          if (itemIndex === index) return list[index - 1];
                          if (itemIndex === index - 1) return list[index];
                          return item;
                        }))}
                        className="btn-cyber btn-ghost btn-sm disabled:opacity-40"
                        aria-label={`Move step ${index + 1} up`}
                      >
                        <ArrowUp size={14} />
                      </button>
                      <button
                        type="button"
                        disabled={index === steps.length - 1}
                        onClick={() => index < steps.length - 1 && pushHistory(steps.map((item, itemIndex, list) => {
                          if (itemIndex === index) return list[index + 1];
                          if (itemIndex === index + 1) return list[index];
                          return item;
                        }))}
                        className="btn-cyber btn-ghost btn-sm disabled:opacity-40"
                        aria-label={`Move step ${index + 1} down`}
                      >
                        <ArrowDown size={14} />
                      </button>
                      <button
                        type="button"
                        onClick={() => pushHistory(steps.filter((candidate) => candidate.id !== step.id))}
                        className="btn-cyber btn-ghost btn-sm"
                        aria-label={`Remove step ${index + 1}`}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>

                  {(step.operationId === 'caesar-encrypt' || step.operationId === 'caesar-decrypt') && (
                    <div className="mt-3">
                      <label htmlFor={`caesar-shift-${step.id}`} className="mb-1.5 block text-xs text-muted-foreground">Shift</label>
                      <input
                        id={`caesar-shift-${step.id}`}
                        type="number"
                        className="input-cyber text-sm"
                        value={step.options?.shift ?? ''}
                        onChange={(event) => {
                          const raw = event.target.value;
                          updateStepOptions(step.id, { shift: raw === '' ? undefined : Number(raw) });
                        }}
                      />
                    </div>
                  )}

                  {(step.operationId === 'xor-text' || step.operationId === 'xor-hex') && (
                    <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
                      <div>
                        <label htmlFor={`xor-key-${step.id}`} className="mb-1.5 block text-xs text-muted-foreground">XOR key</label>
                        <input
                          id={`xor-key-${step.id}`}
                          type="text"
                          className="input-cyber text-sm"
                          value={step.options?.xorKey ?? '0x41'}
                          onChange={(event) =>
                            updateStepOptions(step.id, { xorKey: event.target.value })
                          }
                        />
                      </div>
                      <div>
                        <label htmlFor={`xor-input-format-${step.id}`} className="mb-1.5 block text-xs text-muted-foreground">Input format</label>
                        <select
                          id={`xor-input-format-${step.id}`}
                          className="input-cyber text-sm"
                          value={step.options?.xorInputFormat ?? 'text'}
                          onChange={(event) =>
                            updateStepOptions(step.id, {
                              xorInputFormat: event.target.value as 'text' | 'hex',
                            })
                          }
                        >
                          <option value="text">Text</option>
                          <option value="hex">Hex</option>
                        </select>
                      </div>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-lg border border-border bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Output</p>
              {result?.output && (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => void copyOutput()}
                    className="btn-cyber btn-ghost btn-sm"
                    aria-label="Copy pipeline output"
                  >
                    {copiedOutput ? <Check size={12} className="text-cyber-green" /> : <Copy size={12} />}
                    {copiedOutput ? 'Copied' : 'Copy'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setInput(result.output);
                      setInputEncoding(outputEncoding);
                    }}
                    className="btn-cyber btn-ghost btn-sm"
                    aria-label="Use output as input"
                  >
                    <ArrowLeftRight size={12} /> Use as input
                  </button>
                </div>
              )}
            </div>
            {error ? (
              <p role="alert" className="mt-3 text-sm text-status-fail">{error}</p>
            ) : (
              <pre className="mt-3 max-h-[260px] overflow-auto whitespace-pre-wrap font-mono text-xs">
                {result?.output || 'Run the pipeline to compute output.'}
              </pre>
            )}
          </div>

          <div className="rounded-lg border border-border bg-surface p-4">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Step history</p>
            <div className="mt-3 space-y-2">
              {result?.history.length ? result.history.map((entry, index) => (
                <div key={`${entry.step.id}-${index}`} className="rounded-lg bg-background px-3 py-2">
                  <p className="text-xs text-muted-foreground">{index + 1}. {entry.step.operationId}</p>
                  <pre className="mt-1 max-h-[120px] overflow-auto whitespace-pre-wrap font-mono text-xs">{entry.output}</pre>
                </div>
              )) : (
                <p className="text-sm text-muted-foreground">No execution history yet.</p>
              )}
            </div>
          </div>

          <div className="rounded-lg border border-border bg-surface p-4">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Saved recipes</p>
            <div className="mt-3 space-y-2">
              {recipes.length ? recipes.map((recipe) => (
                <div key={recipe.id} className="flex items-center justify-between gap-3 rounded-lg bg-background px-3 py-2">
                  <div>
                    <p className="text-sm">{recipe.name}</p>
                    <p className="text-xs text-muted-foreground">{recipe.steps.length} step(s)</p>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => {
                        setHistory((current) => [...current.slice(-19), steps]);
                        setSteps(recipe.steps.map((step) => ({
                          ...step,
                          id: crypto.randomUUID(),
                          options: { ...createStep(step.operationId).options, ...step.options },
                        })));
                      }}
                      className="btn-cyber btn-ghost btn-sm"
                    >
                      Load
                    </button>
                    <button
                      type="button"
                      onClick={() => deleteRecipe(recipe.id)}
                      className="btn-cyber btn-ghost btn-sm text-muted-foreground hover:text-cyber-red"
                      aria-label={`Delete recipe ${recipe.name}`}
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>
              )) : (
                <p className="text-sm text-muted-foreground">No saved recipes for this workspace.</p>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
