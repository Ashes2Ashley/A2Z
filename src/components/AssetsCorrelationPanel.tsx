import { useState, type FormEvent } from 'react';
import {
  Search,
  Plus,
  RefreshCw,
  Trash2,
  ShieldCheck,
  ShieldAlert,
  Bell,
  Globe,
  Package,
} from 'lucide-react';
import type {
  CorrelationResponse,
  MonitoredAsset,
  SeverityLevel,
} from '../types/security';

interface AssetsCorrelationPanelProps {
  assets: MonitoredAsset[];
  onAssetAdded: (asset: MonitoredAsset) => void;
  onAssetUpdated: (asset: MonitoredAsset) => void;
  onAssetDeleted: (id: string) => void;
  onStartPlaybook: (templateId: string, targetAsset: string) => void;
  onDispatchAlert: (title: string, description: string, severity: SeverityLevel) => void;
}

export function AssetsCorrelationPanel({
  assets,
  onAssetAdded,
  onAssetUpdated,
  onAssetDeleted,
  onStartPlaybook,
  onDispatchAlert,
}: AssetsCorrelationPanelProps) {
  const [query, setQuery] = useState('');
  const [correlating, setCorrelating] = useState(false);
  const [correlationResult, setCorrelationResult] = useState<CorrelationResponse | null>(null);
  const [correlationError, setCorrelationError] = useState<string | null>(null);

  const [assetKind, setAssetKind] = useState<'domain' | 'package'>('domain');
  const [assetLabel, setAssetLabel] = useState('');
  const [ecosystem, setEcosystem] = useState('npm');
  const [version, setVersion] = useState('');
  const [addingAsset, setAddingAsset] = useState(false);
  const [assetError, setAssetError] = useState<string | null>(null);
  const [auditingId, setAuditingId] = useState<string | null>(null);

  async function handleCorrelate(e: FormEvent) {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) return;
    setCorrelating(true);
    setCorrelationError(null);
    try {
      const res = await fetch(`/api/correlate?q=${encodeURIComponent(trimmed)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Correlation lookup failed');
      setCorrelationResult(data as CorrelationResponse);
    } catch (err) {
      setCorrelationError(err instanceof Error ? err.message : 'Correlation lookup failed');
    } finally {
      setCorrelating(false);
    }
  }

  async function handleAddAsset(e: FormEvent) {
    e.preventDefault();
    const label = assetLabel.trim();
    if (!label) return;
    setAddingAsset(true);
    setAssetError(null);
    try {
      const res = await fetch('/api/assets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          kind: assetKind,
          label,
          ecosystem: assetKind === 'package' ? ecosystem : undefined,
          version: assetKind === 'package' && version.trim() ? version.trim() : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to audit asset');
      onAssetAdded(data.asset as MonitoredAsset);
      setAssetLabel('');
      setVersion('');
    } catch (err) {
      setAssetError(err instanceof Error ? err.message : 'Failed to audit asset');
    } finally {
      setAddingAsset(false);
    }
  }

  async function handleReaudit(id: string) {
    setAuditingId(id);
    try {
      const res = await fetch(`/api/assets/${encodeURIComponent(id)}/audit`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Re-audit failed');
      onAssetUpdated(data.asset as MonitoredAsset);
    } catch (err) {
      setAssetError(err instanceof Error ? err.message : 'Re-audit failed');
    } finally {
      setAuditingId(null);
    }
  }

  async function handleDelete(id: string) {
    const res = await fetch(`/api/assets/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      onAssetDeleted(id);
    }
  }

  return (
    <div className="space-y-6">
      {/* Live Indicator & CVE Cross-Correlation */}
      <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
        <h2 className="text-base font-semibold text-slate-100">
          Real-Time Indicator &amp; Vulnerability Cross-Correlation
        </h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Correlate any IPv4 address, CVE identifier (e.g. CVE-2024-3094), malware family, or vendor against CISA KEV, NVD 2.0, Feodo Tracker, Emerging Threats, Spamhaus DROP, MISP, and CrowdStrike
        </p>

        <form onSubmit={handleCorrelate} className="mt-4 flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Enter IPv4, CVE ID, malware family, or vendor..."
              className="w-full rounded-md border border-slate-800 bg-slate-950 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={correlating}
            className="rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            {correlating ? 'Correlating...' : 'Run Correlation'}
          </button>
        </form>

        {correlationError && (
          <p className="mt-3 text-xs text-red-400">{correlationError}</p>
        )}

        {correlationResult && (
          <div className="mt-5 border-t border-slate-800 pt-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>
                Query: <span className="font-mono text-slate-200">{correlationResult.query}</span>
              </span>
              <span className="font-mono tabular-nums">
                {correlationResult.matchedCount} matched record{correlationResult.matchedCount === 1 ? '' : 's'}
              </span>
            </div>

            {correlationResult.matches.length === 0 ? (
              <p className="mt-3 text-sm text-emerald-400">
                No malicious indicators or active KEV/NVD hits matched across loaded threat feeds.
              </p>
            ) : (
              <div className="mt-3 divide-y divide-slate-800/80 rounded-md border border-slate-800 bg-slate-950/60">
                {correlationResult.matches.map((match, idx) => (
                  <div key={`${match.source}-${idx}`} className="flex flex-col gap-1.5 p-3.5 sm:flex-row sm:items-start sm:justify-between">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span
                          className={`font-mono font-semibold ${
                            match.severity === 'CRITICAL'
                              ? 'text-red-400'
                              : match.severity === 'HIGH'
                                ? 'text-amber-400'
                                : 'text-blue-400'
                          }`}
                        >
                          {match.severity}
                        </span>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="text-slate-400">{match.source}</span>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="font-medium text-slate-100">{match.title}</span>
                      </div>
                      <p className="text-xs text-slate-400">{match.detail}</p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0 text-xs">
                      {match.timestamp && (
                        <span className="font-mono text-slate-500 tabular-nums">{match.timestamp}</span>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          onStartPlaybook(
                            match.category === 'Malicious IP' || match.category === 'CIDR Blocklist'
                              ? 'c2-ip-containment'
                              : 'cisa-kev-triage',
                            correlationResult.query
                          )
                        }
                        className="text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap"
                      >
                        Open Playbook
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Add Authorized Asset or Software Package */}
      <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Monitored Defensive Inventory
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Add an authorized public domain (passive DNS, TLS, security headers, and IP feed correlation) or software package (live OSV.dev &amp; CISA KEV scan)
            </p>
          </div>
          <div className="flex items-center gap-1 rounded-md border border-slate-800 bg-slate-950 p-1 self-start">
            <button
              type="button"
              onClick={() => setAssetKind('domain')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                assetKind === 'domain' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="h-3.5 w-3.5" />
              Public Domain
            </button>
            <button
              type="button"
              onClick={() => setAssetKind('package')}
              className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                assetKind === 'package' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Package className="h-3.5 w-3.5" />
              Software Package
            </button>
          </div>
        </div>

        <form onSubmit={handleAddAsset} className="mt-4 flex flex-col gap-3 md:flex-row">
          {assetKind === 'package' && (
            <select
              value={ecosystem}
              onChange={(e) => setEcosystem(e.target.value)}
              className="rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-blue-500 focus:outline-none"
            >
              <option value="npm">npm</option>
              <option value="PyPI">PyPI</option>
              <option value="Go">Go</option>
              <option value="Maven">Maven</option>
              <option value="crates.io">crates.io</option>
              <option value="RubyGems">RubyGems</option>
            </select>
          )}
          <input
            type="text"
            value={assetLabel}
            onChange={(e) => setAssetLabel(e.target.value)}
            placeholder={assetKind === 'domain' ? 'example.com' : 'Package name (e.g. express, openssl, requests)'}
            className="flex-1 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none font-mono"
          />
          {assetKind === 'package' && (
            <input
              type="text"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              placeholder="Version (optional)"
              className="w-full md:w-40 rounded-md border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none font-mono"
            />
          )}
          <button
            type="submit"
            disabled={addingAsset}
            className="inline-flex items-center justify-center gap-1.5 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="h-4 w-4" />
            {addingAsset ? 'Auditing...' : 'Add & Audit'}
          </button>
        </form>

        {assetError && <p className="mt-3 text-xs text-red-400">{assetError}</p>}

        {/* Empty State or Populated Inventory */}
        {assets.length === 0 ? (
          <div className="mt-6 rounded-lg border border-dashed border-slate-800 bg-slate-950/40 p-10 text-center">
            <ShieldCheck className="mx-auto mb-3 h-7 w-7 text-slate-500" />
            <h3 className="text-sm font-semibold text-slate-200">No monitored assets added yet</h3>
            <p className="mt-1 text-xs text-slate-400 max-w-md mx-auto">
              Add an authorized domain or software dependency above to run a live passive posture audit and real-time threat feed correlation.
            </p>
          </div>
        ) : (
          <div className="mt-6 space-y-4">
            {assets.map((asset) => (
              <div key={asset.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-5">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border-b border-slate-800/80 pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-semibold text-slate-100">{asset.label}</span>
                      <span className="text-xs text-slate-400">
                        · {asset.kind === 'domain' ? 'Domain Posture' : `${asset.ecosystem}${asset.version ? ` @ ${asset.version}` : ''}`}
                      </span>
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-500 tabular-nums">
                      Audited {asset.lastAuditedAt ? new Date(asset.lastAuditedAt).toLocaleString() : 'Never'}
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleReaudit(asset.id)}
                      disabled={auditingId === asset.id}
                      className="inline-flex items-center gap-1.5 rounded border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${auditingId === asset.id ? 'animate-spin' : ''}`} />
                      Re-Audit
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(asset.id)}
                      aria-label={`Remove ${asset.label}`}
                      className="inline-flex items-center rounded border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:text-red-400 hover:bg-slate-800"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {/* Passive Domain Audit Results */}
                {asset.domainAudit && (
                  <div className="mt-4 space-y-4">
                    <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 text-xs">
                      <div>
                        <span className="text-slate-400">Posture Checks Passed</span>
                        <p className="mt-1 font-mono text-sm font-semibold text-slate-100 tabular-nums">
                          {asset.domainAudit.passedChecks} / {asset.domainAudit.totalChecks}
                        </p>
                      </div>
                      <div>
                        <span className="text-slate-400">Resolved IPv4s</span>
                        <p className="mt-1 font-mono text-xs text-slate-200 truncate">
                          {asset.domainAudit.resolvedIps.join(', ')}
                        </p>
                      </div>
                      <div>
                        <span className="text-slate-400">Email Auth (SPF / DMARC)</span>
                        <p className="mt-1 font-mono text-xs">
                          <span className={asset.domainAudit.hasSpf ? 'text-emerald-400' : 'text-amber-400'}>
                            SPF {asset.domainAudit.hasSpf ? 'Present' : 'Missing'}
                          </span>
                          <span className="text-slate-600"> · </span>
                          <span className={asset.domainAudit.hasDmarc ? 'text-emerald-400' : 'text-amber-400'}>
                            DMARC {asset.domainAudit.hasDmarc ? 'Present' : 'Missing'}
                          </span>
                        </p>
                      </div>
                      <div>
                        <span className="text-slate-400">TLS Certificate</span>
                        <p className="mt-1 font-mono text-xs text-slate-200 truncate tabular-nums">
                          {asset.domainAudit.tlsValidTo
                            ? `Expires ${asset.domainAudit.tlsValidTo}`
                            : asset.domainAudit.httpsReachable
                              ? 'HTTPS active'
                              : 'Unreachable'}
                        </p>
                      </div>
                    </div>

                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 text-xs">
                      {asset.domainAudit.headers.map((h) => (
                        <div
                          key={h.name}
                          className="flex items-center justify-between rounded border border-slate-800/80 bg-slate-900/50 px-3 py-2"
                        >
                          <span className="font-mono text-[11px] text-slate-300 truncate pr-2">{h.name}</span>
                          <span className={h.present ? 'text-emerald-400 font-medium' : 'text-amber-400 font-medium'}>
                            {h.present ? 'Set' : 'Missing'}
                          </span>
                        </div>
                      ))}
                    </div>

                    {asset.domainAudit.ipMatches.length > 0 && (
                      <div className="rounded border border-red-900/60 bg-red-950/30 p-3 text-xs text-red-300">
                        <div className="flex items-center gap-2 font-semibold">
                          <ShieldAlert className="h-4 w-4 text-red-400" />
                          Threat Feed Match on Resolved Infrastructure ({asset.domainAudit.ipMatches.length})
                        </div>
                        <ul className="mt-2 space-y-1">
                          {asset.domainAudit.ipMatches.map((m, i) => (
                            <li key={i}>
                              {m.source}: {m.title} — {m.detail}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div className="flex flex-wrap gap-2">
                      {asset.domainAudit.passedChecks < asset.domainAudit.totalChecks && (
                        <button
                          type="button"
                          onClick={() => onStartPlaybook('domain-posture-hardening', asset.label)}
                          className="rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
                        >
                          Launch Hardening Playbook
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          onDispatchAlert(
                            `Domain Posture Report: ${asset.label}`,
                            `Passed ${asset.domainAudit?.passedChecks}/${asset.domainAudit?.totalChecks} posture checks.\nResolved IPs: ${asset.domainAudit?.resolvedIps.join(', ')}\nSPF: ${asset.domainAudit?.hasSpf ? 'Present' : 'Missing'} | DMARC: ${asset.domainAudit?.hasDmarc ? 'Present' : 'Missing'}\nThreat Feed Hits: ${asset.domainAudit?.ipMatches.length ?? 0}`,
                            (asset.domainAudit?.ipMatches.length ?? 0) > 0 ? 'CRITICAL' : 'MEDIUM'
                          )
                        }
                        className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                      >
                        <Bell className="h-3.5 w-3.5" />
                        Send Report to Discord
                      </button>
                    </div>
                  </div>
                )}

                {/* OSV Package Audit Results */}
                {asset.packageAudit && (
                  <div className="mt-4 space-y-3">
                    <div className="flex flex-wrap items-center gap-4 text-xs font-mono tabular-nums">
                      <span className="text-slate-300">
                        OSV Advisories: <strong className="text-slate-100">{asset.packageAudit.vulnerabilities.length}</strong>
                      </span>
                      <span className={asset.packageAudit.kevMatches > 0 ? 'text-red-400 font-semibold' : 'text-slate-400'}>
                        CISA KEV Matches: {asset.packageAudit.kevMatches}
                      </span>
                    </div>

                    {asset.packageAudit.vulnerabilities.length === 0 ? (
                      <p className="text-xs text-emerald-400">
                        No known OSV vulnerabilities returned for this package specification.
                      </p>
                    ) : (
                      <div className="max-h-64 overflow-y-auto divide-y divide-slate-800 rounded border border-slate-800 bg-slate-900/40">
                        {asset.packageAudit.vulnerabilities.map((vuln) => (
                          <div key={vuln.id} className="p-3 text-xs space-y-1">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2 font-mono">
                                <span
                                  className={`font-semibold ${
                                    vuln.severity === 'CRITICAL'
                                      ? 'text-red-400'
                                      : vuln.severity === 'HIGH'
                                        ? 'text-amber-400'
                                        : 'text-blue-400'
                                  }`}
                                >
                                  {vuln.severity}
                                </span>
                                <span className="text-slate-100 font-medium">{vuln.id}</span>
                                {vuln.inCisaKev && (
                                  <span className="text-red-400 font-semibold">· IN CISA KEV</span>
                                )}
                              </div>
                              {vuln.fixedVersions.length > 0 && (
                                <span className="font-mono text-emerald-400">
                                  Fixed: {vuln.fixedVersions.join(', ')}
                                </span>
                              )}
                            </div>
                            <p className="text-slate-400">{vuln.summary}</p>
                          </div>
                        ))}
                      </div>
                    )}

                    {asset.packageAudit.vulnerabilities.length > 0 && (
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          onClick={() => onStartPlaybook('cisa-kev-triage', asset.label)}
                          className="rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500"
                        >
                          Launch Remediation Playbook
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onDispatchAlert(
                              `Package Vulnerability Alert: ${asset.label}`,
                              `Ecosystem: ${asset.packageAudit?.ecosystem}\nOSV Advisories: ${asset.packageAudit?.vulnerabilities.length}\nCISA KEV Matches: ${asset.packageAudit?.kevMatches}`,
                              (asset.packageAudit?.kevMatches ?? 0) > 0 ? 'CRITICAL' : 'HIGH'
                            )
                          }
                          className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
                        >
                          <Bell className="h-3.5 w-3.5" />
                          Notify Discord
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
