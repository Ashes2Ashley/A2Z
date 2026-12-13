import { useState, type FormEvent } from 'react';
import { CheckCircle2, AlertCircle, Send } from 'lucide-react';
import type { AlertDispatchRecord, ConnectorStatus, SeverityLevel } from '../types/security';

interface ConnectorsAlertsPanelProps {
  connectors: ConnectorStatus[];
  discordEnvConfigured: boolean;
  alertHistory: AlertDispatchRecord[];
  onSendDiscordAlert: (
    title: string,
    description: string,
    severity: SeverityLevel,
    webhookUrl?: string
  ) => Promise<void>;
}

export function ConnectorsAlertsPanel({
  connectors,
  discordEnvConfigured,
  alertHistory,
  onSendDiscordAlert,
}: ConnectorsAlertsPanelProps) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<SeverityLevel>('HIGH');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [sending, setSending] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  async function handleSend(e: FormEvent) {
    e.preventDefault();
    if (!title.trim() || !description.trim()) return;
    setSending(true);
    setFeedback(null);
    try {
      await onSendDiscordAlert(
        title.trim(),
        description.trim(),
        severity,
        webhookUrl.trim() || undefined
      );
      setFeedback({ ok: true, msg: 'Incident notification delivered to Discord.' });
      setTitle('');
      setDescription('');
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : 'Failed to deliver Discord notification.',
      });
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Connector Matrix */}
      <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
        <h2 className="text-base font-semibold text-slate-100">
          Threat Intelligence &amp; Alerting Connectors
        </h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Live ingestion health across public feeds and authenticated enterprise sources (configured via AI Studio Secrets)
        </p>

        <div className="mt-5 overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Connector</th>
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium text-right">Records</th>
                <th className="py-2.5 pl-4 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {connectors.map((conn) => (
                <tr key={conn.id} className="hover:bg-slate-900/40">
                  <td className="py-3 pr-4 font-medium text-slate-100 whitespace-nowrap">
                    {conn.name}
                  </td>
                  <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                    {conn.category}
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap">
                    {conn.status === 'online' ? (
                      <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Online
                      </span>
                    ) : conn.status === 'unconfigured' ? (
                      <span className="inline-flex items-center gap-1.5 font-medium text-amber-400">
                        <AlertCircle className="h-3.5 w-3.5" />
                        Unconfigured
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 font-medium text-red-400">
                        <AlertCircle className="h-3.5 w-3.5" />
                        Error
                      </span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-slate-200 tabular-nums whitespace-nowrap">
                    {conn.recordCount.toLocaleString()}
                  </td>
                  <td className="py-3 pl-4 text-slate-400">
                    {conn.message}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Discord Incident Dispatcher + Delivery Log */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
          <h3 className="text-base font-semibold text-slate-100">
            Discord Webhook Incident Dispatch
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            {discordEnvConfigured
              ? 'Server DISCORD_WEBHOOK_URL secret is configured. Leave the URL field blank to use it, or supply a verified Discord webhook URL below.'
              : 'Configure DISCORD_WEBHOOK_URL in AI Studio Secrets or enter a verified https://discord.com/api/webhooks/... URL to dispatch an alert.'}
          </p>

          <form onSubmit={handleSend} className="mt-4 space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Incident title"
                className="sm:col-span-2 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as SeverityLevel)}
                className="rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFO">INFO</option>
              </select>
            </div>

            <textarea
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Verified vulnerability summary, affected asset, or remediation action..."
              className="w-full rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />

            <input
              type="url"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder={
                discordEnvConfigured
                  ? 'Optional override: https://discord.com/api/webhooks/...'
                  : 'https://discord.com/api/webhooks/...'
              }
              className="w-full rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />

            <button
              type="submit"
              disabled={sending}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors"
            >
              <Send className="h-4 w-4" />
              {sending ? 'Sending...' : 'Send Incident Alert'}
            </button>

            {feedback && (
              <p className={`text-xs ${feedback.ok ? 'text-emerald-400' : 'text-red-400'}`}>
                {feedback.msg}
              </p>
            )}
          </form>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
          <h3 className="text-base font-semibold text-slate-100">Alert Dispatch Log</h3>
          <p className="mt-0.5 text-xs text-slate-400">
            Real webhook delivery attempts and HTTP response statuses
          </p>

          {alertHistory.length === 0 ? (
            <div className="mt-6 rounded border border-dashed border-slate-800 p-8 text-center text-xs text-slate-400">
              No webhook alerts dispatched yet.
            </div>
          ) : (
            <div className="mt-4 max-h-72 overflow-y-auto divide-y divide-slate-800/80">
              {alertHistory.map((item) => (
                <div key={item.id} className="py-3 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-100 truncate">{item.title}</span>
                    <span className={`font-mono ${item.success ? 'text-emerald-400' : 'text-red-400'}`}>
                      {item.success ? `Sent (${item.statusCode})` : 'Failed'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono tabular-nums">
                    <span>{item.severity} · {item.detail}</span>
                    <span>{new Date(item.sentAt).toLocaleTimeString()}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
