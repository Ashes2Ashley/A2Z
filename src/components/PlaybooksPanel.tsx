import { useState, type FormEvent } from 'react';
import { CheckSquare, Square, Plus, Trash2, Bell } from 'lucide-react';
import type { PlaybookRun, SeverityLevel } from '../types/security';

interface PlaybookTemplateSummary {
  id: string;
  title: string;
  severity: SeverityLevel;
  stepCount: number;
}

interface PlaybooksPanelProps {
  templates: PlaybookTemplateSummary[];
  runs: PlaybookRun[];
  onCreatePlaybook: (templateId: string, targetAsset: string) => Promise<void>;
  onToggleStep: (runId: string, stepId: string, completed: boolean) => Promise<void>;
  onSaveNotes: (runId: string, notes: string) => Promise<void>;
  onDeleteRun: (runId: string) => Promise<void>;
  onDispatchAlert: (title: string, description: string, severity: SeverityLevel) => void;
}

export function PlaybooksPanel({
  templates,
  runs,
  onCreatePlaybook,
  onToggleStep,
  onSaveNotes,
  onDeleteRun,
  onDispatchAlert,
}: PlaybooksPanelProps) {
  const [selectedTemplate, setSelectedTemplate] = useState(templates[0]?.id ?? 'cisa-kev-triage');
  const [targetAsset, setTargetAsset] = useState('');
  const [creating, setCreating] = useState(false);
  const [draftNotes, setDraftNotes] = useState<Record<string, string>>({});

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!targetAsset.trim()) return;
    setCreating(true);
    try {
      await onCreatePlaybook(selectedTemplate || 'cisa-kev-triage', targetAsset.trim());
      setTargetAsset('');
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Start a Defensive Incident Response Playbook */}
      <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
        <h2 className="text-base font-semibold text-slate-100">
          Automated Defensive Incident Response Playbooks
        </h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Initiate standardized containment and remediation workflows linked to a CVE, malicious indicator, or monitored asset
        </p>

        <form onSubmit={handleSubmit} className="mt-4 flex flex-col gap-3 md:flex-row">
          <select
            value={selectedTemplate}
            onChange={(e) => setSelectedTemplate(e.target.value)}
            className="rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
          >
            {templates.map((tpl) => (
              <option key={tpl.id} value={tpl.id}>
                {tpl.title} ({tpl.severity})
              </option>
            ))}
          </select>
          <input
            type="text"
            value={targetAsset}
            onChange={(e) => setTargetAsset(e.target.value)}
            placeholder="Target CVE, IP, or domain (e.g. CVE-2024-3094)"
            className="flex-1 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none font-mono"
          />
          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center justify-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="h-4 w-4" />
            {creating ? 'Starting...' : 'Start Playbook'}
          </button>
        </form>
      </div>

      {/* Playbook Runs */}
      {runs.length === 0 ? (
        <div className="rounded-lg border border-dashed border-slate-800 bg-[#0F172A] p-10 text-center">
          <h3 className="text-sm font-semibold text-slate-200">No active incident response playbooks</h3>
          <p className="mt-1 text-xs text-slate-400 max-w-md mx-auto">
            Launch a playbook above or directly from any finding in Threat Feeds or Assets &amp; Correlation to track remediation steps and audit timestamps.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {runs.map((run) => {
            const doneCount = run.steps.filter((s) => s.completed).length;
            const noteVal = draftNotes[run.id] ?? run.notes;
            return (
              <div key={run.id} className="rounded-lg border border-slate-800 bg-[#0F172A] p-6 space-y-4">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between border-b border-slate-800 pb-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span
                        className={`font-mono font-semibold ${
                          run.status === 'resolved' ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {run.status === 'resolved' ? 'RESOLVED' : 'ACTIVE'}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono text-blue-400">{run.targetAsset}</span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono text-slate-400 tabular-nums">
                        {doneCount} / {run.steps.length} steps complete
                      </span>
                    </div>
                    <h3 className="mt-1 text-base font-semibold text-slate-100">{run.title}</h3>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        onDispatchAlert(
                          `Playbook Update: ${run.title}`,
                          `Target: ${run.targetAsset}\nStatus: ${run.status.toUpperCase()} (${doneCount}/${run.steps.length} steps completed)\nNotes: ${noteVal || 'None'}`,
                          run.status === 'resolved' ? 'INFO' : run.severity
                        )
                      }
                      className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                    >
                      <Bell className="h-3.5 w-3.5" />
                      Send Summary to Discord
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteRun(run.id)}
                      aria-label="Delete playbook run"
                      className="rounded border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:text-red-400 hover:bg-slate-800"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {run.steps.map((step) => (
                    <button
                      key={step.id}
                      type="button"
                      onClick={() => onToggleStep(run.id, step.id, !step.completed)}
                      className="flex w-full items-start gap-3 rounded-md border border-slate-800/80 bg-slate-950/60 p-3.5 text-left hover:border-slate-700 transition-colors"
                    >
                      {step.completed ? (
                        <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                      ) : (
                        <Square className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
                      )}
                      <div className="flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span
                            className={`text-sm font-medium ${
                              step.completed ? 'text-slate-400 line-through' : 'text-slate-100'
                            }`}
                          >
                            {step.title}
                          </span>
                          {step.completedAt && (
                            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                              Completed {new Date(step.completedAt).toLocaleTimeString()}
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-400">{step.guidance}</p>
                      </div>
                    </button>
                  ))}
                </div>

                <div className="flex flex-col gap-2 pt-2 sm:flex-row">
                  <input
                    type="text"
                    value={noteVal}
                    onChange={(e) =>
                      setDraftNotes((prev) => ({ ...prev, [run.id]: e.target.value }))
                    }
                    placeholder="Add analyst remediation notes or ticket reference..."
                    className="flex-1 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => onSaveNotes(run.id, noteVal)}
                    className="rounded-md border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 whitespace-nowrap"
                  >
                    Save Notes
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
