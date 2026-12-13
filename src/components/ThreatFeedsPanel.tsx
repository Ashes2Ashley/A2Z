import { useMemo, useState } from 'react';
import { Search, ExternalLink, Bell, ShieldCheck, AlertCircle } from 'lucide-react';
import type {
  KevEntry,
  MaliciousIpIndicator,
  NvdCveEntry,
  SeverityLevel,
  ThreatFeedsPayload,
} from '../types/security';

interface ThreatFeedsPanelProps {
  feeds: ThreatFeedsPayload | null;
  loading: boolean;
  onStartPlaybook: (templateId: string, targetAsset: string) => void;
  onDispatchAlert: (title: string, description: string, severity: SeverityLevel) => void;
}

type FeedSourceTab = 'kev' | 'nvd' | 'feodo' | 'blocklists' | 'enterprise';

function severityTextClass(severity: SeverityLevel): string {
  switch (severity) {
    case 'CRITICAL':
      return 'text-red-400';
    case 'HIGH':
      return 'text-amber-400';
    case 'MEDIUM':
      return 'text-yellow-300';
    case 'LOW':
      return 'text-blue-400';
    default:
      return 'text-slate-400';
  }
}

export function ThreatFeedsPanel({
  feeds,
  loading,
  onStartPlaybook,
  onDispatchAlert,
}: ThreatFeedsPanelProps) {
  const [sourceTab, setSourceTab] = useState<FeedSourceTab>('kev');
  const [search, setSearch] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [selectedKev, setSelectedKev] = useState<KevEntry | null>(null);
  const [selectedNvd, setSelectedNvd] = useState<NvdCveEntry | null>(null);
  const [selectedIp, setSelectedIp] = useState<MaliciousIpIndicator | null>(null);

  const q = search.trim().toLowerCase();

  const filteredKev = useMemo(() => {
    if (!feeds) return [];
    return feeds.kev.filter((item) => {
      if (ransomwareOnly && item.knownRansomwareCampaignUse !== 'Known') return false;
      if (!q) return true;
      return (
        item.cveID.toLowerCase().includes(q) ||
        item.vendorProject.toLowerCase().includes(q) ||
        item.product.toLowerCase().includes(q) ||
        item.vulnerabilityName.toLowerCase().includes(q)
      );
    });
  }, [feeds, q, ransomwareOnly]);

  const filteredNvd = useMemo(() => {
    if (!feeds) return [];
    return feeds.nvd.filter((item) => {
      if (!q) return true;
      return (
        item.id.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.cvssSeverity.toLowerCase().includes(q)
      );
    });
  }, [feeds, q]);

  const filteredFeodo = useMemo(() => {
    if (!feeds) return [];
    return feeds.feodo.filter((item) => {
      if (!q) return true;
      return (
        item.ip.toLowerCase().includes(q) ||
        item.malware.toLowerCase().includes(q) ||
        (item.country ?? '').toLowerCase().includes(q) ||
        (item.asName ?? '').toLowerCase().includes(q)
      );
    });
  }, [feeds, q]);

  const filteredEt = useMemo(() => {
    if (!feeds) return [];
    if (!q) return feeds.emergingThreats.slice(0, 100);
    return feeds.emergingThreats.filter((ip) => ip.includes(q)).slice(0, 100);
  }, [feeds, q]);

  const filteredDrop = useMemo(() => {
    if (!feeds) return [];
    if (!q) return feeds.spamhausDrop.slice(0, 100);
    return feeds.spamhausDrop
      .filter((d) => d.cidr.includes(q) || d.sbl.toLowerCase().includes(q))
      .slice(0, 100);
  }, [feeds, q]);

  if (loading && !feeds) {
    return (
      <div className="space-y-4">
        <div className="h-12 rounded-lg border border-slate-800 bg-slate-900/60 animate-pulse" />
        <div className="h-96 rounded-lg border border-slate-800 bg-slate-900/60 animate-pulse" />
      </div>
    );
  }

  if (!feeds) return null;

  const enterpriseItems = [
    ...feeds.enterprise.misp,
    ...feeds.enterprise.crowdstrike,
    ...feeds.enterprise.threatfox,
  ].filter((item) => {
    if (!q) return true;
    return (
      item.indicator.toLowerCase().includes(q) ||
      item.malwareFamily.toLowerCase().includes(q) ||
      item.source.toLowerCase().includes(q)
    );
  });

  const enterpriseConnectors = feeds.connectors.filter((c) => c.category === 'Authenticated Connector');

  return (
    <div className="space-y-5">
      {/* Toolbar: Segmented Source Selector + Live Search */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#0F172A] p-1">
          {(
            [
              { id: 'kev', label: `CISA KEV (${feeds.kev.length})` },
              { id: 'nvd', label: `NIST NVD (${feeds.nvd.length})` },
              { id: 'feodo', label: `Feodo C2 (${feeds.feodo.length})` },
              { id: 'blocklists', label: 'ET & Spamhaus DROP' },
              { id: 'enterprise', label: 'MISP & CrowdStrike' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setSourceTab(tab.id);
                setSelectedKev(null);
                setSelectedNvd(null);
                setSelectedIp(null);
              }}
              className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                sourceTab === tab.id
                  ? 'bg-slate-800 text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3">
          {sourceTab === 'kev' && (
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300 whitespace-nowrap">
              <input
                type="checkbox"
                checked={ransomwareOnly}
                onChange={(e) => setRansomwareOnly(e.target.checked)}
                className="h-4 w-4 rounded border-slate-700 bg-slate-900 text-blue-600 focus:ring-blue-500"
              />
              Ransomware-linked only
            </label>
          )}
          <div className="relative min-w-[260px] flex-1 sm:flex-initial">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter CVE, vendor, IP, malware..."
              className="w-full rounded-md border border-slate-800 bg-[#0F172A] py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* Main Data Grid + Optional Detail Inspector */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className={selectedKev || selectedNvd || selectedIp ? 'xl:col-span-2' : 'xl:col-span-3'}>
          {sourceTab === 'kev' && (
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0F172A]">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400">
                      <th className="px-4 py-3 font-medium">CVE ID</th>
                      <th className="px-4 py-3 font-medium">Vendor &amp; Product</th>
                      <th className="px-4 py-3 font-medium">Ransomware</th>
                      <th className="px-4 py-3 font-medium text-right">Date Added</th>
                      <th className="px-4 py-3 font-medium text-right">Due Date</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {filteredKev.slice(0, 60).map((item) => (
                      <tr
                        key={item.cveID}
                        onClick={() => setSelectedKev(item)}
                        className={`cursor-pointer transition-colors hover:bg-slate-800/40 ${
                          selectedKev?.cveID === item.cveID ? 'bg-slate-800/60' : ''
                        }`}
                      >
                        <td className="px-4 py-2.5 font-mono font-medium text-blue-400 whitespace-nowrap">
                          {item.cveID}
                        </td>
                        <td className="px-4 py-2.5 text-slate-200">
                          <div className="font-medium">{item.vendorProject} · {item.product}</div>
                          <div className="text-slate-400 truncate max-w-md">{item.vulnerabilityName}</div>
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span
                            className={`font-medium ${
                              item.knownRansomwareCampaignUse === 'Known'
                                ? 'text-red-400'
                                : 'text-slate-400'
                            }`}
                          >
                            {item.knownRansomwareCampaignUse === 'Known' ? 'Known Campaign' : 'Unconfirmed'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-slate-400 tabular-nums whitespace-nowrap">
                          {item.dateAdded}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-slate-300 tabular-nums whitespace-nowrap">
                          {item.dueDate}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {filteredKev.length === 0 && (
                <div className="p-8 text-center text-sm text-slate-400">
                  No CISA KEV entries match your filter.
                </div>
              )}
            </div>
          )}

          {sourceTab === 'nvd' && (
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0F172A]">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400">
                      <th className="px-4 py-3 font-medium">CVE ID</th>
                      <th className="px-4 py-3 font-medium">Severity / CVSS</th>
                      <th className="px-4 py-3 font-medium">Summary</th>
                      <th className="px-4 py-3 font-medium text-right">Published</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {filteredNvd.map((item) => (
                      <tr
                        key={item.id}
                        onClick={() => setSelectedNvd(item)}
                        className={`cursor-pointer transition-colors hover:bg-slate-800/40 ${
                          selectedNvd?.id === item.id ? 'bg-slate-800/60' : ''
                        }`}
                      >
                        <td className="px-4 py-2.5 font-mono font-medium text-blue-400 whitespace-nowrap">
                          {item.id}
                          {item.inCisaKev && (
                            <span className="ml-2 text-red-400 font-semibold">KEV</span>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono whitespace-nowrap tabular-nums">
                          <span className={`font-semibold ${severityTextClass(item.cvssSeverity)}`}>
                            {item.cvssSeverity}
                          </span>
                          <span className="text-slate-400">
                            {item.cvssScore !== null ? ` · ${item.cvssScore.toFixed(1)}` : ' · Pending'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-300">
                          <div className="line-clamp-2 max-w-xl">{item.description}</div>
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-slate-400 tabular-nums whitespace-nowrap">
                          {item.published.slice(0, 10)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {filteredNvd.length === 0 && (
                <div className="p-8 text-center text-sm text-slate-400">
                  No recent NVD CVE entries matched your search.
                </div>
              )}
            </div>
          )}

          {sourceTab === 'feodo' && (
            <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0F172A]">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400">
                      <th className="px-4 py-3 font-medium">C2 IP : Port</th>
                      <th className="px-4 py-3 font-medium">Malware Family</th>
                      <th className="px-4 py-3 font-medium">Status</th>
                      <th className="px-4 py-3 font-medium">ASN / Country</th>
                      <th className="px-4 py-3 font-medium text-right">Last Online</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {filteredFeodo.slice(0, 80).map((item) => (
                      <tr
                        key={`${item.ip}-${item.port ?? 'any'}`}
                        onClick={() => setSelectedIp(item)}
                        className={`cursor-pointer transition-colors hover:bg-slate-800/40 ${
                          selectedIp?.ip === item.ip ? 'bg-slate-800/60' : ''
                        }`}
                      >
                        <td className="px-4 py-2.5 font-mono font-medium text-slate-100 whitespace-nowrap tabular-nums">
                          {item.ip}{item.port ? `:${item.port}` : ''}
                        </td>
                        <td className="px-4 py-2.5 font-medium text-amber-300 whitespace-nowrap">
                          {item.malware}
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span className={item.status === 'online' ? 'text-red-400 font-medium' : 'text-slate-400'}>
                            {item.status === 'online' ? 'Active C2' : 'Offline'}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-300">
                          {item.country ?? '—'} · AS{item.asNumber ?? '—'} {item.asName ?? ''}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-slate-400 tabular-nums whitespace-nowrap">
                          {item.lastOnline ?? item.firstSeen ?? '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {filteredFeodo.length === 0 && (
                <div className="p-8 text-center text-sm text-slate-400">
                  No Feodo Tracker C2 IP indicators matched your search.
                </div>
              )}
            </div>
          )}

          {sourceTab === 'blocklists' && (
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">Emerging Threats Compromised IPs</h3>
                    <p className="text-xs text-slate-400 tabular-nums">
                      Showing {filteredEt.length} of {feeds.emergingThreats.length} loaded indicators
                    </p>
                  </div>
                </div>
                <div className="mt-3 max-h-96 overflow-y-auto divide-y divide-slate-800/70 font-mono text-xs tabular-nums">
                  {filteredEt.map((ip) => (
                    <div key={ip} className="flex items-center justify-between py-2">
                      <span className="text-slate-200">{ip}</span>
                      <button
                        type="button"
                        onClick={() => onStartPlaybook('c2-ip-containment', ip)}
                        className="font-sans text-xs text-blue-400 hover:text-blue-300"
                      >
                        Contain IP
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">Spamhaus DROP Netblocks</h3>
                    <p className="text-xs text-slate-400 tabular-nums">
                      Showing {filteredDrop.length} of {feeds.spamhausDrop.length} hijacked CIDR blocks
                    </p>
                  </div>
                </div>
                <div className="mt-3 max-h-96 overflow-y-auto divide-y divide-slate-800/70 font-mono text-xs tabular-nums">
                  {filteredDrop.map((row) => (
                    <div key={row.cidr} className="flex items-center justify-between py-2">
                      <span className="text-slate-200">{row.cidr}</span>
                      <span className="text-slate-400">{row.sbl}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {sourceTab === 'enterprise' && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                {enterpriseConnectors.map((conn) => (
                  <div key={conn.id} className="rounded-lg border border-slate-800 bg-[#0F172A] p-5">
                    <div className="flex items-center justify-between">
                      <h3 className="text-sm font-semibold text-slate-100">{conn.name}</h3>
                      {conn.status === 'online' ? (
                        <ShieldCheck className="h-4 w-4 text-emerald-400" />
                      ) : (
                        <AlertCircle className="h-4 w-4 text-amber-400" />
                      )}
                    </div>
                    <p className="mt-2 text-xs text-slate-400">{conn.message}</p>
                    <p className="mt-3 font-mono text-xs text-slate-300">
                      Env: {conn.requiredEnvVars.join(', ')}
                    </p>
                  </div>
                ))}
              </div>

              {enterpriseItems.length > 0 ? (
                <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0F172A]">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-slate-900/70 text-slate-400">
                        <th className="px-4 py-3 font-medium">Source</th>
                        <th className="px-4 py-3 font-medium">Indicator</th>
                        <th className="px-4 py-3 font-medium">Type / Malware</th>
                        <th className="px-4 py-3 font-medium">Confidence</th>
                        <th className="px-4 py-3 font-medium text-right">First Seen</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {enterpriseItems.map((item) => (
                        <tr key={item.id} className="hover:bg-slate-800/40">
                          <td className="px-4 py-2.5 font-medium text-blue-400">{item.source}</td>
                          <td className="px-4 py-2.5 font-mono text-slate-100">{item.indicator}</td>
                          <td className="px-4 py-2.5 text-slate-300">
                            {item.type} · {item.malwareFamily}
                          </td>
                          <td className="px-4 py-2.5 text-slate-300">{item.confidence}</td>
                          <td className="px-4 py-2.5 text-right font-mono text-slate-400 tabular-nums">
                            {item.firstSeen}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-8 text-center">
                  <p className="text-sm font-medium text-slate-200">
                    No authenticated MISP, CrowdStrike, or ThreatFox records ingested yet
                  </p>
                  <p className="mt-1 text-xs text-slate-400 max-w-xl mx-auto">
                    Add your organization&apos;s API credentials in AI Studio Secrets (MISP_BASE_URL / MISP_API_KEY,
                    CROWDSTRIKE_CLIENT_ID / CROWDSTRIKE_CLIENT_SECRET, or ABUSECH_AUTH_KEY) and refresh feeds to stream live indicators.
                  </p>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Detail Inspector Side Panel */}
        {selectedKev && (
          <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5 space-y-4 h-fit">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-mono text-sm font-semibold text-blue-400">{selectedKev.cveID}</p>
                <h3 className="mt-1 text-sm font-semibold text-slate-100">{selectedKev.vulnerabilityName}</h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedKev(null)}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Close
              </button>
            </div>
            <p className="text-xs leading-relaxed text-slate-300">{selectedKev.shortDescription}</p>
            <div className="border-t border-slate-800 pt-3 space-y-2 text-xs">
              <div>
                <span className="text-slate-400">Required Action: </span>
                <span className="text-slate-200">{selectedKev.requiredAction}</span>
              </div>
              <div className="font-mono tabular-nums text-slate-400">
                Added {selectedKev.dateAdded} · Due {selectedKev.dueDate}
              </div>
              {selectedKev.cwes.length > 0 && (
                <div className="font-mono text-slate-400">CWE: {selectedKev.cwes.join(', ')}</div>
              )}
            </div>
            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                onClick={() => onStartPlaybook('cisa-kev-triage', selectedKev.cveID)}
                className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
              >
                Launch Triage Playbook
              </button>
              <button
                type="button"
                onClick={() =>
                  onDispatchAlert(
                    `CISA KEV Advisory: ${selectedKev.cveID}`,
                    `${selectedKev.vendorProject} ${selectedKev.product} — ${selectedKev.shortDescription}\nRequired Action: ${selectedKev.requiredAction}`,
                    selectedKev.knownRansomwareCampaignUse === 'Known' ? 'CRITICAL' : 'HIGH'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 transition-colors"
              >
                <Bell className="h-3.5 w-3.5" />
                Notify Discord
              </button>
            </div>
          </div>
        )}

        {selectedNvd && (
          <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5 space-y-4 h-fit">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-mono text-sm font-semibold text-blue-400">{selectedNvd.id}</p>
                <p className={`mt-0.5 font-mono text-xs font-semibold ${severityTextClass(selectedNvd.cvssSeverity)}`}>
                  {selectedNvd.cvssSeverity}
                  {selectedNvd.cvssScore !== null ? ` · CVSS ${selectedNvd.cvssScore.toFixed(1)}` : ''}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedNvd(null)}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Close
              </button>
            </div>
            <p className="text-xs leading-relaxed text-slate-300">{selectedNvd.description}</p>
            {selectedNvd.cvssVector && (
              <p className="rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-400 break-all">
                {selectedNvd.cvssVector}
              </p>
            )}
            {selectedNvd.references.length > 0 && (
              <div className="space-y-1 border-t border-slate-800 pt-3">
                <p className="text-xs font-medium text-slate-300">References</p>
                {selectedNvd.references.map((ref) => (
                  <a
                    key={ref}
                    href={ref}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center gap-1 text-xs text-blue-400 hover:underline truncate"
                  >
                    <ExternalLink className="h-3 w-3 shrink-0" />
                    <span className="truncate">{ref}</span>
                  </a>
                ))}
              </div>
            )}
            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                onClick={() => onStartPlaybook('cisa-kev-triage', selectedNvd.id)}
                className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
              >
                Start Triage Playbook
              </button>
            </div>
          </div>
        )}

        {selectedIp && (
          <div className="rounded-lg border border-slate-800 bg-[#0F172A] p-5 space-y-4 h-fit">
            <div className="flex items-start justify-between gap-2">
              <div>
                <p className="font-mono text-sm font-semibold text-amber-300">
                  {selectedIp.ip}{selectedIp.port ? `:${selectedIp.port}` : ''}
                </p>
                <p className="mt-0.5 text-xs text-slate-400">{selectedIp.malware} · {selectedIp.source}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedIp(null)}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Close
              </button>
            </div>
            <div className="space-y-1.5 text-xs text-slate-300 font-mono">
              <div>Status: {selectedIp.status}</div>
              <div>Country: {selectedIp.country ?? 'Unknown'}</div>
              <div>ASN: {selectedIp.asNumber ?? 'N/A'} ({selectedIp.asName ?? 'Unknown'})</div>
              <div>First Seen: {selectedIp.firstSeen ?? 'N/A'}</div>
              <div>Last Online: {selectedIp.lastOnline ?? 'N/A'}</div>
            </div>
            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                onClick={() => onStartPlaybook('c2-ip-containment', selectedIp.ip)}
                className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 transition-colors"
              >
                Contain Indicator
              </button>
              <button
                type="button"
                onClick={() =>
                  onDispatchAlert(
                    `Malicious C2 IP Detected: ${selectedIp.ip}`,
                    `Malware Family: ${selectedIp.malware}\nStatus: ${selectedIp.status}\nASN: ${selectedIp.asNumber ?? 'N/A'} (${selectedIp.asName ?? 'Unknown'})`,
                    selectedIp.status === 'online' ? 'CRITICAL' : 'HIGH'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 transition-colors"
              >
                <Bell className="h-3.5 w-3.5" />
                Notify Discord
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
