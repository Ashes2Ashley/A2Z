import { useCallback, useEffect, useState } from 'react';
import {
  LayoutDashboard,
  Radar,
  ShieldCheck,
  ListChecks,
  PlugZap,
  RefreshCw,
  Menu,
  X,
} from 'lucide-react';
import { OverviewPanel } from './components/OverviewPanel';
import { ThreatFeedsPanel } from './components/ThreatFeedsPanel';
import { AssetsCorrelationPanel } from './components/AssetsCorrelationPanel';
import { PlaybooksPanel } from './components/PlaybooksPanel';
import { ConnectorsAlertsPanel } from './components/ConnectorsAlertsPanel';
import type {
  AlertDispatchRecord,
  MonitoredAsset,
  PlaybookRun,
  SeverityLevel,
  ThreatFeedsPayload,
  ThreatIntelOverview,
} from './types/security';

type NavSection = 'overview' | 'feeds' | 'assets' | 'playbooks' | 'connectors';

interface PlaybookTemplateSummary {
  id: string;
  title: string;
  severity: SeverityLevel;
  stepCount: number;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview & Trends', icon: LayoutDashboard },
  { id: 'feeds', label: 'Threat Feeds', icon: Radar },
  { id: 'assets', label: 'Assets & Correlation', icon: ShieldCheck },
  { id: 'playbooks', label: 'Response Playbooks', icon: ListChecks },
  { id: 'connectors', label: 'Connectors & Alerts', icon: PlugZap },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavSection>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [overview, setOverview] = useState<ThreatIntelOverview | null>(null);
  const [feeds, setFeeds] = useState<ThreatFeedsPayload | null>(null);
  const [assets, setAssets] = useState<MonitoredAsset[]>([]);
  const [templates, setTemplates] = useState<PlaybookTemplateSummary[]>([]);
  const [playbooks, setPlaybooks] = useState<PlaybookRun[]>([]);
  const [discordEnvConfigured, setDiscordEnvConfigured] = useState(false);
  const [alertHistory, setAlertHistory] = useState<AlertDispatchRecord[]>([]);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bannerMessage, setBannerMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const loadAll = useCallback(async (forceRefresh = false) => {
    if (forceRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    try {
      if (forceRefresh) {
        await fetch('/api/feeds/refresh', { method: 'POST' });
      }
      const [overviewRes, feedsRes, assetsRes, playbooksRes, alertsRes] = await Promise.all([
        fetch('/api/overview'),
        fetch('/api/feeds'),
        fetch('/api/assets'),
        fetch('/api/playbooks'),
        fetch('/api/alerts'),
      ]);

      if (!overviewRes.ok || !feedsRes.ok) {
        throw new Error('Failed to load live threat intelligence feeds from backend.');
      }

      const [overviewData, feedsData, assetsData, playbooksData, alertsData] = await Promise.all([
        overviewRes.json(),
        feedsRes.json(),
        assetsRes.json(),
        playbooksRes.json(),
        alertsRes.json(),
      ]);

      setOverview(overviewData as ThreatIntelOverview);
      setFeeds(feedsData as ThreatFeedsPayload);
      setAssets(Array.isArray(assetsData.assets) ? (assetsData.assets as MonitoredAsset[]) : []);
      setTemplates(
        Array.isArray(playbooksData.templates)
          ? (playbooksData.templates as PlaybookTemplateSummary[])
          : []
      );
      setPlaybooks(Array.isArray(playbooksData.runs) ? (playbooksData.runs as PlaybookRun[]) : []);
      setDiscordEnvConfigured(Boolean(alertsData.discordEnvConfigured));
      setAlertHistory(
        Array.isArray(alertsData.alerts) ? (alertsData.alerts as AlertDispatchRecord[]) : []
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to sync threat feeds');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadAll(false);
  }, [loadAll]);

  function notify(ok: boolean, text: string) {
    setBannerMessage({ ok, text });
    setTimeout(() => {
      setBannerMessage((curr) => (curr?.text === text ? null : curr));
    }, 5000);
  }

  async function handleCreatePlaybook(templateId: string, targetAsset: string) {
    const res = await fetch('/api/playbooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ templateId, targetAsset }),
    });
    const data = await res.json();
    if (!res.ok) {
      notify(false, data.error || 'Could not start playbook');
      return;
    }
    setPlaybooks((prev) => [data.run as PlaybookRun, ...prev]);
    setActiveTab('playbooks');
    notify(true, `Playbook initiated for ${targetAsset}`);
  }

  async function handleToggleStep(runId: string, stepId: string, completed: boolean) {
    const res = await fetch(`/api/playbooks/${encodeURIComponent(runId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ stepId, completed }),
    });
    if (res.ok) {
      const data = await res.json();
      setPlaybooks((prev) => prev.map((r) => (r.id === runId ? (data.run as PlaybookRun) : r)));
    }
  }

  async function handleSaveNotes(runId: string, notes: string) {
    const res = await fetch(`/api/playbooks/${encodeURIComponent(runId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ notes }),
    });
    if (res.ok) {
      const data = await res.json();
      setPlaybooks((prev) => prev.map((r) => (r.id === runId ? (data.run as PlaybookRun) : r)));
      notify(true, 'Playbook analyst notes saved');
    }
  }

  async function handleDeleteRun(runId: string) {
    const res = await fetch(`/api/playbooks/${encodeURIComponent(runId)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      setPlaybooks((prev) => prev.filter((r) => r.id !== runId));
    }
  }

  async function handleSendDiscordAlert(
    title: string,
    description: string,
    severity: SeverityLevel,
    webhookUrl?: string
  ) {
    const res = await fetch('/api/alerts/discord', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, description, severity, webhookUrl }),
    });
    const data = await res.json();
    if (data.record) {
      setAlertHistory((prev) => [data.record as AlertDispatchRecord, ...prev]);
    }
    if (!res.ok) {
      const errMsg = data.error || 'Discord webhook delivery failed';
      notify(false, errMsg);
      throw new Error(errMsg);
    }
    notify(true, 'Discord incident alert delivered');
  }

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Overview';

  return (
    <div className="flex min-h-screen bg-[#0B1120] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-60 lg:flex-col lg:border-r lg:border-slate-800 lg:bg-[#0B1120]">
        <div className="flex h-14 items-center border-b border-slate-800 px-5">
          <span className="font-display text-base font-semibold tracking-tight text-slate-50 whitespace-nowrap">
            Sentinel Audit
          </span>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-slate-800/90 text-slate-50'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 p-4 text-xs text-slate-500">
          <p className="font-medium text-slate-400">Defensive Security Console</p>
          <p className="mt-1">Live CISA KEV · NVD · OSV · Abuse.ch</p>
        </div>
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0B1120]">
            <div className="flex h-14 items-center justify-between border-b border-slate-800 px-5">
              <span className="font-display text-base font-semibold text-slate-50">
                Sentinel Audit
              </span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 px-3 py-4">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveTab(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-sm font-medium whitespace-nowrap ${
                      active ? 'bg-slate-800 text-slate-50' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* 3-Zone Top Bar */}
        <header className="flex h-14 items-center justify-between gap-8 border-b border-slate-800 bg-[#0B1120] px-4 sm:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <h1 className="truncate text-sm font-semibold text-slate-100 whitespace-nowrap">
              Sentinel Audit / {currentNavLabel}
            </h1>
          </div>

          <div className="hidden md:block text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
            {overview?.lastSync
              ? `Synced ${new Date(overview.lastSync).toLocaleTimeString()}`
              : 'Syncing live feeds...'}
          </div>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() => loadAll(true)}
              disabled={refreshing}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
              {refreshing ? 'Syncing...' : 'Refresh Feeds'}
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-[1320px] space-y-5">
            {bannerMessage && (
              <div
                className={`flex items-center justify-between rounded-md border px-4 py-2.5 text-xs ${
                  bannerMessage.ok
                    ? 'border-emerald-900/70 bg-emerald-950/40 text-emerald-300'
                    : 'border-red-900/70 bg-red-950/40 text-red-300'
                }`}
              >
                <span>{bannerMessage.text}</span>
                <button
                  type="button"
                  onClick={() => setBannerMessage(null)}
                  className="ml-4 text-slate-400 hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
            )}

            {activeTab === 'overview' && (
              <OverviewPanel
                overview={overview}
                loading={loading}
                error={error}
                onRetry={() => loadAll(true)}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === 'feeds' && (
              <ThreatFeedsPanel
                feeds={feeds}
                loading={loading}
                onStartPlaybook={handleCreatePlaybook}
                onDispatchAlert={(title, desc, sev) => {
                  handleSendDiscordAlert(title, desc, sev).catch(() => {});
                }}
              />
            )}

            {activeTab === 'assets' && (
              <AssetsCorrelationPanel
                assets={assets}
                onAssetAdded={(asset) => setAssets((prev) => [asset, ...prev])}
                onAssetUpdated={(asset) =>
                  setAssets((prev) => prev.map((a) => (a.id === asset.id ? asset : a)))
                }
                onAssetDeleted={(id) =>
                  setAssets((prev) => prev.filter((a) => a.id !== id))
                }
                onStartPlaybook={handleCreatePlaybook}
                onDispatchAlert={(title, desc, sev) => {
                  handleSendDiscordAlert(title, desc, sev).catch(() => {});
                }}
              />
            )}

            {activeTab === 'playbooks' && (
              <PlaybooksPanel
                templates={templates}
                runs={playbooks}
                onCreatePlaybook={handleCreatePlaybook}
                onToggleStep={handleToggleStep}
                onSaveNotes={handleSaveNotes}
                onDeleteRun={handleDeleteRun}
                onDispatchAlert={(title, desc, sev) => {
                  handleSendDiscordAlert(title, desc, sev).catch(() => {});
                }}
              />
            )}

            {activeTab === 'connectors' && (
              <ConnectorsAlertsPanel
                connectors={overview?.connectors ?? []}
                discordEnvConfigured={discordEnvConfigured}
                alertHistory={alertHistory}
                onSendDiscordAlert={handleSendDiscordAlert}
              />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
