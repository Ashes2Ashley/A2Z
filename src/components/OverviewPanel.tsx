import { useState } from 'react';
import { RefreshCw, ArrowUpRight, AlertTriangle, ShieldAlert, Globe, Activity } from 'lucide-react';
import type { ThreatIntelOverview } from '../types/security';

interface OverviewPanelProps {
  overview: ThreatIntelOverview | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onNavigate: (tab: 'overview' | 'feeds' | 'assets' | 'playbooks' | 'connectors') => void;
}

export function OverviewPanel({
  overview,
  loading,
  error,
  onRetry,
  onNavigate,
}: OverviewPanelProps) {
  const [hoveredMonth, setHoveredMonth] = useState<string | null>(null);

  if (loading && !overview) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((idx) => (
            <div key={idx} className="h-28 rounded-lg border border-slate-800 bg-slate-900/60 animate-pulse" />
          ))}
        </div>
        <div className="h-80 rounded-lg border border-slate-800 bg-slate-900/60 animate-pulse" />
      </div>
    );
  }

  if (error && !overview) {
    return (
      <div className="rounded-lg border border-red-900/60 bg-slate-900 p-8 text-center">
        <AlertTriangle className="mx-auto mb-3 h-7 w-7 text-red-400" />
        <h2 className="text-base font-semibold text-slate-100">Unable to load live threat feeds</h2>
        <p className="mt-1 text-sm text-slate-400">{error}</p>
        <button
          onClick={onRetry}
          className="mt-4 inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 transition-colors"
        >
          <RefreshCw className="h-4 w-4" />
          Retry Feed Sync
        </button>
      </div>
    );
  }

  if (!overview) return null;

  const maxTrend = Math.max(1, ...overview.kevTrends.map((t) => t.totalAdded));
  const maxVendor = Math.max(1, ...overview.topVendors.map((v) => v.count));
  const maxMalware = Math.max(1, ...overview.malwareBreakdown.map((m) => m.count));
  const hoveredPoint = overview.kevTrends.find((t) => t.month === hoveredMonth) ?? overview.kevTrends.at(-1) ?? null;

  const onlineConnectors = overview.connectors.filter((c) => c.status === 'online').length;
  const totalBlocklistIndicators =
    overview.feodoIpCount + overview.emergingThreatsCount + overview.spamhausDropCount;

  return (
    <div className="space-y-6">
      {/* 4-Column Live KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>CISA Known Exploited CVEs</span>
            <ShieldAlert className="h-4 w-4 text-slate-500" />
          </div>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-50 tabular-nums">
            {overview.kevTotalCount.toLocaleString()}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            <span className="text-red-400 font-medium">{overview.kevRansomwareCount.toLocaleString()}</span> ransomware-linked
            {overview.kevCatalogVersion ? ` · v${overview.kevCatalogVersion}` : ''}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Live Malicious IP &amp; Netblocks</span>
            <Globe className="h-4 w-4 text-slate-500" />
          </div>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-50 tabular-nums">
            {totalBlocklistIndicators.toLocaleString()}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {overview.feodoIpCount.toLocaleString()} C2 · {overview.emergingThreatsCount.toLocaleString()} ET · {overview.spamhausDropCount.toLocaleString()} DROP
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Recent NVD CVEs (14-Day)</span>
            <Activity className="h-4 w-4 text-slate-500" />
          </div>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-50 tabular-nums">
            {overview.nvdSampleCount.toLocaleString()}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {overview.feodoOnlineCount.toLocaleString()} active online botnet C2 hosts
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Threat Connectors</span>
            <button
              onClick={() => onNavigate('connectors')}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors"
            >
              Manage
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
          <p className="mt-2 font-mono text-3xl font-semibold text-slate-50 tabular-nums">
            {onlineConnectors} / {overview.connectors.length}
          </p>
          <p className="mt-1.5 text-xs text-slate-400">
            Public feeds online · MISP &amp; CrowdStrike ready
          </p>
        </div>
      </div>

      {/* Historical KEV Exploitation Trend (Real CISA dateAdded Aggregation) */}
      <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Historical Vulnerability Exploitation Trend (18 Months)
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Computed directly from CISA KEV catalog addition timestamps and known ransomware campaign flags
            </p>
          </div>
          {hoveredPoint && (
            <div className="flex items-center gap-4 text-xs font-mono tabular-nums text-slate-300">
              <span>{hoveredPoint.month}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span>Total: {hoveredPoint.totalAdded}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-red-400">Ransomware: {hoveredPoint.ransomwareLinked}</span>
            </div>
          )}
        </div>

        {overview.kevTrends.length === 0 ? (
          <div className="mt-6 rounded border border-slate-800 bg-slate-950/60 p-8 text-center text-sm text-slate-400">
            No historical CISA KEV timeline records available yet.
          </div>
        ) : (
          <div className="mt-6">
            <div className="flex h-52 items-end gap-1.5 sm:gap-2 border-b border-slate-800 pb-2">
              {overview.kevTrends.map((point) => {
                const totalHeightPct = Math.max(4, Math.round((point.totalAdded / maxTrend) * 100));
                const ransomHeightPct =
                  point.totalAdded > 0
                    ? Math.round((point.ransomwareLinked / point.totalAdded) * 100)
                    : 0;
                const isSelected = hoveredPoint?.month === point.month;

                return (
                  <button
                    key={point.month}
                    type="button"
                    onMouseEnter={() => setHoveredMonth(point.month)}
                    onFocus={() => setHoveredMonth(point.month)}
                    onClick={() => setHoveredMonth(point.month)}
                    aria-label={`${point.month}: ${point.totalAdded} CVEs added, ${point.ransomwareLinked} ransomware-linked`}
                    className="group flex h-full flex-1 flex-col items-center justify-end focus:outline-none"
                  >
                    <div
                      style={{ height: `${totalHeightPct}%` }}
                      className={`relative w-full max-w-[34px] overflow-hidden rounded-t transition-colors ${
                        isSelected ? 'bg-blue-500' : 'bg-blue-600/75 group-hover:bg-blue-500'
                      }`}
                    >
                      {ransomHeightPct > 0 && (
                        <div
                          style={{ height: `${ransomHeightPct}%` }}
                          className="absolute bottom-0 left-0 right-0 bg-red-500/90"
                        />
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
            <div className="mt-2 flex items-center justify-between text-[11px] font-mono text-slate-500 tabular-nums">
              <span>{overview.kevTrends[0]?.month}</span>
              <div className="flex items-center gap-4 text-slate-400 font-sans">
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block h-2.5 w-2.5 bg-blue-600 rounded-xs" />
                  All KEV Additions
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="inline-block h-2.5 w-2.5 bg-red-500 rounded-xs" />
                  Ransomware-Linked
                </span>
              </div>
              <span>{overview.kevTrends.at(-1)?.month}</span>
            </div>
          </div>
        )}
      </div>

      {/* Two-Column Breakdown: Top Targeted Vendors & Active Botnet Families */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Most Exploited Vendors (CISA KEV)
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Aggregated across all {overview.kevTotalCount.toLocaleString()} catalog entries
              </p>
            </div>
            <button
              onClick={() => onNavigate('feeds')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors whitespace-nowrap"
            >
              Inspect Catalog
            </button>
          </div>
          <div className="mt-5 space-y-3">
            {overview.topVendors.map((item) => {
              const pct = Math.round((item.count / maxVendor) * 100);
              return (
                <div key={item.vendor} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-200 truncate pr-4">{item.vendor}</span>
                    <span className="font-mono text-slate-400 tabular-nums">{item.count}</span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded bg-slate-800">
                    <div
                      style={{ width: `${pct}%` }}
                      className="h-full bg-blue-500"
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Botnet C2 Malware Families (Feodo Tracker)
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Live Abuse.ch C2 infrastructure distribution
              </p>
            </div>
            <button
              onClick={() => onNavigate('assets')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors whitespace-nowrap"
            >
              Cross-Correlate IPs
            </button>
          </div>
          <div className="mt-5 space-y-3">
            {overview.malwareBreakdown.length === 0 ? (
              <p className="text-sm text-slate-400">No Feodo Tracker indicators loaded.</p>
            ) : (
              overview.malwareBreakdown.map((item) => {
                const pct = Math.round((item.count / maxMalware) * 100);
                return (
                  <div key={item.malware} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-200 truncate pr-4">{item.malware}</span>
                      <span className="font-mono text-slate-400 tabular-nums">{item.count} C2 IPs</span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded bg-slate-800">
                      <div
                        style={{ width: `${pct}%` }}
                        className="h-full bg-amber-500"
                      />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
