import express from 'express';
import dotenv from 'dotenv';
import fs from 'node:fs/promises';
import path from 'node:path';
import dns from 'node:dns/promises';
import tls from 'node:tls';
import net from 'node:net';
import crypto from 'node:crypto';
import { createServer as createViteServer } from 'vite';
import type {
  AlertDispatchRecord,
  ConnectorStatus,
  CorrelationMatch,
  DomainAuditResult,
  DropNetblock,
  EnterpriseFeedItem,
  HistoricalTrendPoint,
  KevEntry,
  MaliciousIpIndicator,
  MalwareBreakdownPoint,
  MonitoredAsset,
  NvdCveEntry,
  OsvVulnerability,
  PackageAuditResult,
  PlaybookRun,
  SeverityLevel,
  ThreatFeedsPayload,
  ThreatIntelOverview,
  VendorBreakdownPoint,
} from './src/types/security.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.resolve(DATA_DIR, 'sentinel-state.json');
const FEED_CACHE_TTL_MS = 5 * 60 * 1000;

if (!STATE_FILE.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid state file path configuration');
}

interface PersistedWorkspaceState {
  assets: MonitoredAsset[];
  playbooks: PlaybookRun[];
  alertHistory: AlertDispatchRecord[];
}

interface FeedCacheState {
  lastSync: string | null;
  lastSyncMs: number;
  kevCatalogVersion: string | null;
  kevDateReleased: string | null;
  kev: KevEntry[];
  nvd: NvdCveEntry[];
  feodo: MaliciousIpIndicator[];
  emergingThreats: string[];
  spamhausDrop: DropNetblock[];
  misp: EnterpriseFeedItem[];
  crowdstrike: EnterpriseFeedItem[];
  threatfox: EnterpriseFeedItem[];
  connectors: ConnectorStatus[];
}

const feedCache: FeedCacheState = {
  lastSync: null,
  lastSyncMs: 0,
  kevCatalogVersion: null,
  kevDateReleased: null,
  kev: [],
  nvd: [],
  feodo: [],
  emergingThreats: [],
  spamhausDrop: [],
  misp: [],
  crowdstrike: [],
  threatfox: [],
  connectors: [],
};

let refreshInFlight: Promise<void> | null = null;

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    return isPrivateOrReservedIpv4(ip);
  }
  if (version === 6) {
    const normalized = ip.toLowerCase();
    if (normalized === '::1' || normalized === '::') return true;
    if (normalized.startsWith('fe80:') || normalized.startsWith('fc') || normalized.startsWith('fd')) {
      return true;
    }
    if (normalized.startsWith('::ffff:')) {
      return isPrivateOrReservedIpv4(normalized.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

function ipv4ToUint32(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split('.').map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function isIpInCidr(ip: string, cidr: string): boolean {
  const [network, prefixStr] = cidr.split('/');
  const prefix = Number(prefixStr);
  if (!network || Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
  const ipNum = ipv4ToUint32(ip);
  const netNum = ipv4ToUint32(network);
  if (ipNum === null || netNum === null) return false;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

async function validateExternalHttpsUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL format');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only HTTP/HTTPS protocols are permitted');
  }
  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    net.isIP(hostname) !== 0
  ) {
    if (net.isIP(hostname) === 0 || isPrivateOrReservedIp(hostname)) {
      throw new Error('Private, loopback, or internal hostnames are blocked');
    }
  }
  const addresses = await dns.lookup(hostname, { all: true });
  if (!addresses.length || addresses.some((entry) => isPrivateOrReservedIp(entry.address))) {
    throw new Error('Resolved IP address belongs to a restricted network range');
  }
  return parsed;
}

function validateDiscordWebhookUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Invalid Discord webhook URL');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    parsed.protocol !== 'https:' ||
    (host !== 'discord.com' && host !== 'discordapp.com') ||
    !parsed.pathname.startsWith('/api/webhooks/')
  ) {
    throw new Error('Webhook URL must be an HTTPS discord.com or discordapp.com /api/webhooks/ endpoint');
  }
  return parsed;
}

function normalizeSeverity(raw: string | null | undefined, score: number | null): SeverityLevel {
  const upper = (raw || '').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH' || upper === 'MEDIUM' || upper === 'LOW') {
    return upper;
  }
  if (score !== null) {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    if (score > 0) return 'LOW';
  }
  return 'INFO';
}

async function readWorkspaceState(): Promise<PersistedWorkspaceState> {
  try {
    const raw = await fs.readFile(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<PersistedWorkspaceState>;
    return {
      assets: Array.isArray(parsed.assets) ? parsed.assets : [],
      playbooks: Array.isArray(parsed.playbooks) ? parsed.playbooks : [],
      alertHistory: Array.isArray(parsed.alertHistory) ? parsed.alertHistory : [],
    };
  } catch {
    return { assets: [], playbooks: [], alertHistory: [] };
  }
}

async function writeWorkspaceState(state: PersistedWorkspaceState): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const tempFile = path.resolve(DATA_DIR, `sentinel-state.${process.pid}.tmp`);
  if (!tempFile.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid temp file path');
  }
  await fs.writeFile(tempFile, JSON.stringify(state, null, 2), 'utf8');
  await fs.rename(tempFile, STATE_FILE);
}

async function fetchCisaKev(): Promise<{
  connector: ConnectorStatus;
  catalogVersion: string | null;
  dateReleased: string | null;
  items: KevEntry[];
}> {
  const url = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
  const now = new Date().toISOString();
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      catalogVersion?: string;
      dateReleased?: string;
      vulnerabilities?: Array<Record<string, unknown>>;
    };
    const rawItems = Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
    const items: KevEntry[] = rawItems
      .map((item) => ({
        cveID: String(item.cveID ?? ''),
        vendorProject: String(item.vendorProject ?? 'Unknown'),
        product: String(item.product ?? 'Unknown'),
        vulnerabilityName: String(item.vulnerabilityName ?? ''),
        dateAdded: String(item.dateAdded ?? ''),
        shortDescription: String(item.shortDescription ?? ''),
        requiredAction: String(item.requiredAction ?? ''),
        dueDate: String(item.dueDate ?? ''),
        knownRansomwareCampaignUse: String(item.knownRansomwareCampaignUse ?? 'Unknown'),
        cwes: Array.isArray(item.cwes) ? item.cwes.map(String) : [],
      }))
      .sort((a, b) => b.dateAdded.localeCompare(a.dateAdded));

    return {
      catalogVersion: data.catalogVersion ?? null,
      dateReleased: data.dateReleased ?? null,
      items,
      connector: {
        id: 'cisa-kev',
        name: 'CISA KEV Catalog',
        category: 'Public Feed',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: `Catalog v${data.catalogVersion ?? 'latest'} synced live`,
        requiredEnvVars: [],
      },
    };
  } catch (err) {
    return {
      catalogVersion: null,
      dateReleased: null,
      items: [],
      connector: {
        id: 'cisa-kev',
        name: 'CISA KEV Catalog',
        category: 'Public Feed',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `Sync failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: [],
      },
    };
  }
}

async function fetchNvdRecent(kevIds: Set<string>): Promise<{
  connector: ConnectorStatus;
  items: NvdCveEntry[];
}> {
  const now = new Date().toISOString();
  const end = new Date();
  const start = new Date(end.getTime() - 14 * 24 * 60 * 60 * 1000);
  const pubStart = start.toISOString().replace(/\.\d{3}Z$/, '.000');
  const pubEnd = end.toISOString().replace(/\.\d{3}Z$/, '.000');
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(pubStart)}&pubEndDate=${encodeURIComponent(pubEnd)}&resultsPerPage=40`;

  const headers: Record<string, string> = { Accept: 'application/json' };
  if (process.env.NVD_API_KEY) {
    headers.apiKey = process.env.NVD_API_KEY;
  }

  try {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(10000) });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      vulnerabilities?: Array<{
        cve?: {
          id?: string;
          published?: string;
          lastModified?: string;
          vulnStatus?: string;
          descriptions?: Array<{ lang?: string; value?: string }>;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
            cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
            cvssMetricV40?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
          };
          weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
          references?: Array<{ url?: string }>;
        };
      }>;
    };

    const items: NvdCveEntry[] = (data.vulnerabilities ?? [])
      .map((entry) => {
        const cve = entry.cve ?? {};
        const id = String(cve.id ?? '');
        const metric =
          cve.metrics?.cvssMetricV40?.[0]?.cvssData ??
          cve.metrics?.cvssMetricV31?.[0]?.cvssData ??
          cve.metrics?.cvssMetricV30?.[0]?.cvssData;
        const score = typeof metric?.baseScore === 'number' ? metric.baseScore : null;
        const description =
          cve.descriptions?.find((d) => d.lang === 'en')?.value ??
          cve.descriptions?.[0]?.value ??
          'No description published.';
        const cwes = (cve.weaknesses ?? [])
          .flatMap((w) => w.description ?? [])
          .map((d) => d.value ?? '')
          .filter((v) => v.startsWith('CWE-'));
        const references = (cve.references ?? [])
          .map((r) => r.url ?? '')
          .filter(Boolean)
          .slice(0, 3);

        return {
          id,
          published: String(cve.published ?? ''),
          lastModified: String(cve.lastModified ?? ''),
          vulnStatus: String(cve.vulnStatus ?? 'Published'),
          description,
          cvssScore: score,
          cvssSeverity: normalizeSeverity(metric?.baseSeverity, score),
          cvssVector: metric?.vectorString ?? null,
          cwes: Array.from(new Set(cwes)),
          references,
          inCisaKev: kevIds.has(id),
        };
      })
      .sort((a, b) => b.published.localeCompare(a.published));

    return {
      items,
      connector: {
        id: 'nvd-cve',
        name: 'NIST NVD CVE 2.0',
        category: 'Public Feed',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: process.env.NVD_API_KEY ? 'Authenticated NVD API active' : 'Public NVD CVE 2.0 feed active (14-day window)',
        requiredEnvVars: ['NVD_API_KEY'],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'nvd-cve',
        name: 'NIST NVD CVE 2.0',
        category: 'Public Feed',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `Sync failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: ['NVD_API_KEY'],
      },
    };
  }
}

async function fetchFeodoTracker(): Promise<{
  connector: ConnectorStatus;
  items: MaliciousIpIndicator[];
}> {
  const now = new Date().toISOString();
  const url = 'https://feodotracker.abuse.ch/downloads/ipblocklist.json';
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const raw = (await res.json()) as Array<Record<string, unknown>>;
    const items: MaliciousIpIndicator[] = (Array.isArray(raw) ? raw : []).map((row) => ({
      ip: String(row.ip_address ?? ''),
      port: typeof row.port === 'number' ? row.port : null,
      status: String(row.status ?? 'unknown'),
      hostname: row.hostname ? String(row.hostname) : null,
      asNumber: typeof row.as_number === 'number' ? row.as_number : null,
      asName: row.as_name ? String(row.as_name) : null,
      country: row.country ? String(row.country) : null,
      firstSeen: row.first_seen ? String(row.first_seen) : null,
      lastOnline: row.last_online ? String(row.last_online) : null,
      malware: String(row.malware ?? 'Unknown'),
      source: 'Feodo Tracker',
    }));

    return {
      items,
      connector: {
        id: 'feodo-tracker',
        name: 'Abuse.ch Feodo Tracker',
        category: 'Public Feed',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: 'Live botnet C2 IP blocklist synced',
        requiredEnvVars: [],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'feodo-tracker',
        name: 'Abuse.ch Feodo Tracker',
        category: 'Public Feed',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `Sync failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: [],
      },
    };
  }
}

async function fetchEmergingThreats(): Promise<{
  connector: ConnectorStatus;
  items: string[];
}> {
  const now = new Date().toISOString();
  const url = 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt';
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const items = text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#') && net.isIPv4(line));

    return {
      items,
      connector: {
        id: 'emerging-threats',
        name: 'Proofpoint Emerging Threats',
        category: 'Public Feed',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: 'Compromised IP blocklist synced',
        requiredEnvVars: [],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'emerging-threats',
        name: 'Proofpoint Emerging Threats',
        category: 'Public Feed',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `Sync failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: [],
      },
    };
  }
}

async function fetchSpamhausDrop(): Promise<{
  connector: ConnectorStatus;
  items: DropNetblock[];
}> {
  const now = new Date().toISOString();
  const url = 'https://www.spamhaus.org/drop/drop.txt';
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const items: DropNetblock[] = [];
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith(';')) continue;
      const [cidrPart, sblPart] = trimmed.split(';').map((s) => s.trim());
      if (cidrPart && cidrPart.includes('/')) {
        items.push({
          cidr: cidrPart,
          sbl: sblPart ?? 'DROP',
          source: 'Spamhaus DROP',
        });
      }
    }

    return {
      items,
      connector: {
        id: 'spamhaus-drop',
        name: 'Spamhaus DROP Netblocks',
        category: 'Public Feed',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: 'Hijacked & malicious BGP netblocks synced',
        requiredEnvVars: [],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'spamhaus-drop',
        name: 'Spamhaus DROP Netblocks',
        category: 'Public Feed',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `Sync failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: [],
      },
    };
  }
}

async function fetchMispFeed(): Promise<{
  connector: ConnectorStatus;
  items: EnterpriseFeedItem[];
}> {
  const baseUrl = process.env.MISP_BASE_URL?.trim();
  const apiKey = process.env.MISP_API_KEY?.trim();
  const now = new Date().toISOString();

  if (!baseUrl || !apiKey) {
    return {
      items: [],
      connector: {
        id: 'misp',
        name: 'MISP Threat Sharing',
        category: 'Authenticated Connector',
        configured: false,
        status: 'unconfigured',
        recordCount: 0,
        lastFetched: null,
        message: 'Set MISP_BASE_URL and MISP_API_KEY in Secrets to ingest live MISP attributes.',
        requiredEnvVars: ['MISP_BASE_URL', 'MISP_API_KEY'],
      },
    };
  }

  try {
    const validated = await validateExternalHttpsUrl(baseUrl);
    const endpoint = new URL('/attributes/restSearch', validated).toString();
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: apiKey,
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ returnFormat: 'json', limit: 50, to_ids: true }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as {
      response?: { Attribute?: Array<Record<string, unknown>> };
    };
    const attrs = data.response?.Attribute ?? [];
    const items: EnterpriseFeedItem[] = attrs.map((attr) => ({
      id: String(attr.id ?? crypto.randomUUID()),
      indicator: String(attr.value ?? ''),
      type: String(attr.type ?? 'attribute'),
      malwareFamily: String(attr.category ?? 'MISP Indicator'),
      confidence: attr.to_ids ? 'High (IDS)' : 'Informational',
      firstSeen: attr.timestamp ? new Date(Number(attr.timestamp) * 1000).toISOString().slice(0, 10) : now.slice(0, 10),
      source: 'MISP',
      context: String(attr.comment ?? `Event #${attr.event_id ?? 'N/A'}`),
    }));

    return {
      items,
      connector: {
        id: 'misp',
        name: 'MISP Threat Sharing',
        category: 'Authenticated Connector',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: `Connected to ${validated.hostname}`,
        requiredEnvVars: ['MISP_BASE_URL', 'MISP_API_KEY'],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'misp',
        name: 'MISP Threat Sharing',
        category: 'Authenticated Connector',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `MISP connection error: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: ['MISP_BASE_URL', 'MISP_API_KEY'],
      },
    };
  }
}

async function fetchCrowdStrikeFeed(): Promise<{
  connector: ConnectorStatus;
  items: EnterpriseFeedItem[];
}> {
  const clientId = process.env.CROWDSTRIKE_CLIENT_ID?.trim();
  const clientSecret = process.env.CROWDSTRIKE_CLIENT_SECRET?.trim();
  const baseUrl = process.env.CROWDSTRIKE_BASE_URL?.trim() || 'https://api.crowdstrike.com';
  const now = new Date().toISOString();

  if (!clientId || !clientSecret) {
    return {
      items: [],
      connector: {
        id: 'crowdstrike',
        name: 'CrowdStrike Falcon Intel',
        category: 'Authenticated Connector',
        configured: false,
        status: 'unconfigured',
        recordCount: 0,
        lastFetched: null,
        message: 'Set CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET in Secrets to ingest Falcon Intel.',
        requiredEnvVars: ['CROWDSTRIKE_CLIENT_ID', 'CROWDSTRIKE_CLIENT_SECRET'],
      },
    };
  }

  try {
    const validated = await validateExternalHttpsUrl(baseUrl);
    const tokenRes = await fetch(new URL('/oauth2/token', validated).toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: clientId, client_secret: clientSecret }).toString(),
      signal: AbortSignal.timeout(10000),
    });
    if (!tokenRes.ok) throw new Error(`OAuth2 HTTP ${tokenRes.status}`);
    const tokenPayload = (await tokenRes.json()) as { access_token?: string };
    if (!tokenPayload.access_token) throw new Error('Missing access_token in OAuth2 response');

    const intelRes = await fetch(new URL('/intel/combined/indicators/v1?limit=50', validated).toString(), {
      headers: { Authorization: `Bearer ${tokenPayload.access_token}` },
      signal: AbortSignal.timeout(10000),
    });
    if (!intelRes.ok) throw new Error(`Intel API HTTP ${intelRes.status}`);
    const intelPayload = (await intelRes.json()) as {
      resources?: Array<Record<string, unknown>>;
    };
    const items: EnterpriseFeedItem[] = (intelPayload.resources ?? []).map((row) => ({
      id: String(row.id ?? crypto.randomUUID()),
      indicator: String(row.indicator ?? ''),
      type: String(row.type ?? 'indicator'),
      malwareFamily: Array.isArray(row.malware_families) && row.malware_families.length
        ? String(row.malware_families[0])
        : 'Falcon Intel',
      confidence: String(row.malicious_confidence ?? 'medium'),
      firstSeen: row.published_date ? new Date(Number(row.published_date) * 1000).toISOString().slice(0, 10) : now.slice(0, 10),
      source: 'CrowdStrike',
      context: Array.isArray(row.actors) && row.actors.length
        ? `Adversary: ${row.actors.join(', ')}`
        : 'CrowdStrike Falcon Intelligence',
    }));

    return {
      items,
      connector: {
        id: 'crowdstrike',
        name: 'CrowdStrike Falcon Intel',
        category: 'Authenticated Connector',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: `Connected to ${validated.hostname}`,
        requiredEnvVars: ['CROWDSTRIKE_CLIENT_ID', 'CROWDSTRIKE_CLIENT_SECRET'],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'crowdstrike',
        name: 'CrowdStrike Falcon Intel',
        category: 'Authenticated Connector',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `CrowdStrike error: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: ['CROWDSTRIKE_CLIENT_ID', 'CROWDSTRIKE_CLIENT_SECRET'],
      },
    };
  }
}

async function fetchThreatFoxFeed(): Promise<{
  connector: ConnectorStatus;
  items: EnterpriseFeedItem[];
}> {
  const authKey = process.env.ABUSECH_AUTH_KEY?.trim();
  const now = new Date().toISOString();

  if (!authKey) {
    return {
      items: [],
      connector: {
        id: 'threatfox',
        name: 'Abuse.ch ThreatFox',
        category: 'Authenticated Connector',
        configured: false,
        status: 'unconfigured',
        recordCount: 0,
        lastFetched: null,
        message: 'Set ABUSECH_AUTH_KEY in Secrets to enable ThreatFox & URLhaus authenticated feeds.',
        requiredEnvVars: ['ABUSECH_AUTH_KEY'],
      },
    };
  }

  try {
    const res = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: {
        'Auth-Key': authKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ query: 'get_iocs', days: 3 }),
      signal: AbortSignal.timeout(10000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = (await res.json()) as {
      query_status?: string;
      data?: Array<Record<string, unknown>>;
    };
    const items: EnterpriseFeedItem[] = (Array.isArray(payload.data) ? payload.data : [])
      .slice(0, 60)
      .map((row) => ({
        id: String(row.id ?? crypto.randomUUID()),
        indicator: String(row.ioc ?? ''),
        type: String(row.ioc_type ?? 'ioc'),
        malwareFamily: String(row.malware_printable ?? row.malware ?? 'Unknown'),
        confidence: `${row.confidence_level ?? 0}%`,
        firstSeen: String(row.first_seen ?? now).slice(0, 10),
        source: 'ThreatFox',
        context: String(row.threat_type_desc ?? row.threat_type ?? 'ThreatFox IOC'),
      }));

    return {
      items,
      connector: {
        id: 'threatfox',
        name: 'Abuse.ch ThreatFox',
        category: 'Authenticated Connector',
        configured: true,
        status: 'online',
        recordCount: items.length,
        lastFetched: now,
        message: 'ThreatFox 3-day IOC feed synced',
        requiredEnvVars: ['ABUSECH_AUTH_KEY'],
      },
    };
  } catch (err) {
    return {
      items: [],
      connector: {
        id: 'threatfox',
        name: 'Abuse.ch ThreatFox',
        category: 'Authenticated Connector',
        configured: true,
        status: 'error',
        recordCount: 0,
        lastFetched: now,
        message: `ThreatFox error: ${err instanceof Error ? err.message : 'Unknown error'}`,
        requiredEnvVars: ['ABUSECH_AUTH_KEY'],
      },
    };
  }
}

async function refreshAllFeeds(force = false): Promise<void> {
  if (!force && feedCache.lastSyncMs > 0 && Date.now() - feedCache.lastSyncMs < FEED_CACHE_TTL_MS) {
    return;
  }
  if (refreshInFlight) {
    return refreshInFlight;
  }

  refreshInFlight = (async () => {
    try {
      const [kevRes, feodoRes, etRes, dropRes, mispRes, csRes, tfRes] = await Promise.all([
        fetchCisaKev(),
        fetchFeodoTracker(),
        fetchEmergingThreats(),
        fetchSpamhausDrop(),
        fetchMispFeed(),
        fetchCrowdStrikeFeed(),
        fetchThreatFoxFeed(),
      ]);

      const kevIds = new Set(kevRes.items.map((item) => item.cveID));
      const nvdRes = await fetchNvdRecent(kevIds);

      const discordConfigured = Boolean(process.env.DISCORD_WEBHOOK_URL?.trim());
      const discordConnector: ConnectorStatus = {
        id: 'discord-webhook',
        name: 'Discord Incident Webhook',
        category: 'Alerting',
        configured: discordConfigured,
        status: discordConfigured ? 'online' : 'unconfigured',
        recordCount: 0,
        lastFetched: null,
        message: discordConfigured
          ? 'Environment webhook configured for automated incident dispatches'
          : 'Set DISCORD_WEBHOOK_URL in Secrets or provide a verified webhook URL during dispatch.',
        requiredEnvVars: ['DISCORD_WEBHOOK_URL'],
      };

      feedCache.lastSync = new Date().toISOString();
      feedCache.lastSyncMs = Date.now();
      feedCache.kevCatalogVersion = kevRes.catalogVersion;
      feedCache.kevDateReleased = kevRes.dateReleased;
      feedCache.kev = kevRes.items;
      feedCache.nvd = nvdRes.items;
      feedCache.feodo = feodoRes.items;
      feedCache.emergingThreats = etRes.items;
      feedCache.spamhausDrop = dropRes.items;
      feedCache.misp = mispRes.items;
      feedCache.crowdstrike = csRes.items;
      feedCache.threatfox = tfRes.items;
      feedCache.connectors = [
        kevRes.connector,
        nvdRes.connector,
        feodoRes.connector,
        etRes.connector,
        dropRes.connector,
        mispRes.connector,
        csRes.connector,
        tfRes.connector,
        discordConnector,
      ];
    } finally {
      refreshInFlight = null;
    }
  })();

  return refreshInFlight;
}

function buildOverview(): ThreatIntelOverview {
  const monthBuckets = new Map<string, { totalAdded: number; ransomwareLinked: number }>();
  const vendorCounts = new Map<string, number>();
  let ransomwareCount = 0;

  for (const item of feedCache.kev) {
    const isRansomware = item.knownRansomwareCampaignUse.toLowerCase() === 'known';
    if (isRansomware) ransomwareCount += 1;

    if (item.dateAdded && item.dateAdded.length >= 7) {
      const ym = item.dateAdded.slice(0, 7);
      const bucket = monthBuckets.get(ym) ?? { totalAdded: 0, ransomwareLinked: 0 };
      bucket.totalAdded += 1;
      if (isRansomware) bucket.ransomwareLinked += 1;
      monthBuckets.set(ym, bucket);
    }

    const vendor = item.vendorProject || 'Unknown';
    vendorCounts.set(vendor, (vendorCounts.get(vendor) ?? 0) + 1);
  }

  const kevTrends: HistoricalTrendPoint[] = Array.from(monthBuckets.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-18)
    .map(([month, counts]) => ({
      month,
      totalAdded: counts.totalAdded,
      ransomwareLinked: counts.ransomwareLinked,
    }));

  const topVendors: VendorBreakdownPoint[] = Array.from(vendorCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([vendor, count]) => ({ vendor, count }));

  const malwareCounts = new Map<string, number>();
  let feodoOnlineCount = 0;
  for (const item of feedCache.feodo) {
    if (item.status === 'online') feodoOnlineCount += 1;
    malwareCounts.set(item.malware, (malwareCounts.get(item.malware) ?? 0) + 1);
  }

  const malwareBreakdown: MalwareBreakdownPoint[] = Array.from(malwareCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([malware, count]) => ({ malware, count }));

  return {
    lastSync: feedCache.lastSync,
    kevCatalogVersion: feedCache.kevCatalogVersion,
    kevDateReleased: feedCache.kevDateReleased,
    kevTotalCount: feedCache.kev.length,
    kevRansomwareCount: ransomwareCount,
    nvdSampleCount: feedCache.nvd.length,
    feodoIpCount: feedCache.feodo.length,
    feodoOnlineCount,
    emergingThreatsCount: feedCache.emergingThreats.length,
    spamhausDropCount: feedCache.spamhausDrop.length,
    connectors: feedCache.connectors,
    kevTrends,
    topVendors,
    malwareBreakdown,
  };
}

function correlateQueryAgainstCache(queryRaw: string): CorrelationMatch[] {
  const q = queryRaw.trim();
  const qLower = q.toLowerCase();
  const matches: CorrelationMatch[] = [];
  const isIp = net.isIPv4(q);

  for (const kev of feedCache.kev) {
    if (
      kev.cveID.toLowerCase() === qLower ||
      kev.vendorProject.toLowerCase().includes(qLower) ||
      kev.product.toLowerCase().includes(qLower) ||
      kev.vulnerabilityName.toLowerCase().includes(qLower)
    ) {
      matches.push({
        source: 'CISA KEV',
        category: 'KEV',
        severity: kev.knownRansomwareCampaignUse === 'Known' ? 'CRITICAL' : 'HIGH',
        title: `${kev.cveID} · ${kev.vendorProject} ${kev.product}`,
        detail: `${kev.vulnerabilityName}. Required action: ${kev.requiredAction} (Due ${kev.dueDate})`,
        timestamp: kev.dateAdded,
      });
    }
    if (matches.length >= 40) break;
  }

  for (const cve of feedCache.nvd) {
    if (cve.id.toLowerCase() === qLower || cve.description.toLowerCase().includes(qLower)) {
      matches.push({
        source: 'NIST NVD 2.0',
        category: 'NVD',
        severity: cve.cvssSeverity,
        title: `${cve.id}${cve.cvssScore !== null ? ` (CVSS ${cve.cvssScore.toFixed(1)})` : ''}`,
        detail: cve.description.slice(0, 240),
        timestamp: cve.published.slice(0, 10),
      });
    }
  }

  for (const indicator of feedCache.feodo) {
    if (
      indicator.ip === q ||
      (indicator.hostname && indicator.hostname.toLowerCase().includes(qLower)) ||
      indicator.malware.toLowerCase().includes(qLower)
    ) {
      matches.push({
        source: 'Feodo Tracker',
        category: 'Malicious IP',
        severity: indicator.status === 'online' ? 'CRITICAL' : 'HIGH',
        title: `${indicator.ip}${indicator.port ? `:${indicator.port}` : ''} · ${indicator.malware}`,
        detail: `Status: ${indicator.status} · ASN ${indicator.asNumber ?? 'N/A'} (${indicator.asName ?? 'Unknown'}) · Country ${indicator.country ?? 'N/A'}`,
        timestamp: indicator.lastOnline ?? indicator.firstSeen ?? '',
      });
    }
  }

  if (isIp) {
    if (feedCache.emergingThreats.includes(q)) {
      matches.push({
        source: 'Emerging Threats',
        category: 'Malicious IP',
        severity: 'HIGH',
        title: `${q} · Compromised Host`,
        detail: 'IP address is listed on the Proofpoint Emerging Threats compromised-ips blocklist.',
        timestamp: feedCache.lastSync?.slice(0, 10) ?? '',
      });
    }
    for (const drop of feedCache.spamhausDrop) {
      if (isIpInCidr(q, drop.cidr)) {
        matches.push({
          source: 'Spamhaus DROP',
          category: 'CIDR Blocklist',
          severity: 'CRITICAL',
          title: `${q} matched ${drop.cidr}`,
          detail: `Belongs to Spamhaus Don't Route Or Peer netblock (${drop.sbl}).`,
          timestamp: feedCache.lastSync?.slice(0, 10) ?? '',
        });
      }
    }
  }

  for (const item of [...feedCache.misp, ...feedCache.crowdstrike, ...feedCache.threatfox]) {
    if (item.indicator.toLowerCase().includes(qLower) || item.malwareFamily.toLowerCase().includes(qLower)) {
      matches.push({
        source: item.source,
        category: 'Enterprise Intel',
        severity: 'HIGH',
        title: `${item.indicator} · ${item.malwareFamily}`,
        detail: `${item.type} (${item.confidence}) — ${item.context}`,
        timestamp: item.firstSeen,
      });
    }
  }

  return matches.slice(0, 50);
}

async function queryOsvLive(packageName: string, ecosystem: string, version?: string): Promise<PackageAuditResult> {
  const body: Record<string, unknown> = {
    package: { name: packageName, ecosystem },
  };
  if (version && version.trim()) {
    body.version = version.trim();
  }

  const res = await fetch('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) {
    throw new Error(`OSV API returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as {
    vulns?: Array<{
      id?: string;
      aliases?: string[];
      summary?: string;
      details?: string;
      published?: string;
      severity?: Array<{ type?: string; score?: string }>;
      database_specific?: { severity?: string };
      affected?: Array<{
        ranges?: Array<{ events?: Array<{ fixed?: string }> }>;
      }>;
    }>;
  };

  const kevSet = new Set(feedCache.kev.map((k) => k.cveID));
  let kevMatches = 0;

  const vulnerabilities: OsvVulnerability[] = (data.vulns ?? []).slice(0, 40).map((v) => {
    const aliases = Array.isArray(v.aliases) ? v.aliases : [];
    const inCev = aliases.some((a) => kevSet.has(a)) || (v.id ? kevSet.has(v.id) : false);
    if (inCev) kevMatches += 1;

    const fixedVersions = Array.from(
      new Set(
        (v.affected ?? [])
          .flatMap((a) => a.ranges ?? [])
          .flatMap((r) => r.events ?? [])
          .map((e) => e.fixed ?? '')
          .filter(Boolean)
      )
    ).slice(0, 4);

    const dbSev = v.database_specific?.severity;
    const severity = inCev ? 'CRITICAL' : normalizeSeverity(dbSev, null);

    return {
      id: String(v.id ?? 'OSV-UNKNOWN'),
      aliases,
      summary: String(v.summary ?? v.details ?? 'No summary provided').slice(0, 240),
      severity,
      cvssScore: null,
      fixedVersions,
      inCisaKev: inCev,
      published: String(v.published ?? '').slice(0, 10),
    };
  });

  return {
    ecosystem,
    packageName,
    version: version?.trim() || null,
    auditedAt: new Date().toISOString(),
    vulnerabilities,
    kevMatches,
  };
}

async function probeTlsCertificate(hostname: string): Promise<{ validTo: string | null; issuer: string | null }> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        timeout: 5000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const validTo = cert?.valid_to ? new Date(cert.valid_to).toISOString().slice(0, 10) : null;
          const rawIssuer = cert?.issuer?.O ?? cert?.issuer?.CN ?? null;
          const issuer = Array.isArray(rawIssuer) ? rawIssuer.join(', ') : rawIssuer;
          socket.end();
          resolve({ validTo, issuer });
        } catch {
          socket.end();
          resolve({ validTo: null, issuer: null });
        }
      }
    );
    socket.on('error', () => {
      socket.destroy();
      resolve({ validTo: null, issuer: null });
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ validTo: null, issuer: null });
    });
  });
}

async function runPassiveDomainAudit(domainInput: string): Promise<DomainAuditResult> {
  const domain = domainInput.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain) || domain.endsWith('.local') || domain.endsWith('.internal')) {
    throw new Error('Enter a valid public domain name (e.g., example.com)');
  }

  let resolvedIps: string[] = [];
  try {
    resolvedIps = await dns.resolve4(domain);
  } catch {
    const lookupRes = await dns.lookup(domain, { all: true });
    resolvedIps = lookupRes.map((r) => r.address);
  }

  if (!resolvedIps.length) {
    throw new Error(`No DNS A records resolved for ${domain}`);
  }
  if (resolvedIps.some((ip) => isPrivateOrReservedIp(ip))) {
    throw new Error('Domain resolves to a private, loopback, or restricted IP range');
  }

  const ipMatches: CorrelationMatch[] = [];
  for (const ip of resolvedIps) {
    ipMatches.push(...correlateQueryAgainstCache(ip));
  }

  const mxRecords = await dns.resolveMx(domain).then((rows) => rows.map((r) => r.exchange)).catch(() => []);
  const txtRecords = await dns
    .resolveTxt(domain)
    .then((rows) => rows.map((r) => r.join('')))
    .catch(() => []);
  const dmarcRecords = await dns
    .resolveTxt(`_dmarc.${domain}`)
    .then((rows) => rows.map((r) => r.join('')))
    .catch(() => []);

  const hasSpf = txtRecords.some((txt) => txt.toLowerCase().includes('v=spf1'));
  const hasDmarc = dmarcRecords.some((txt) => txt.toLowerCase().includes('v=dmarc1'));

  let httpsReachable = false;
  let httpStatus: number | null = null;
  const headerNames = [
    'strict-transport-security',
    'content-security-policy',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
  ];
  let headers = headerNames.map((name) => ({ name, present: false, value: null as string | null }));

  try {
    const response = await fetch(`https://${domain}`, {
      method: 'HEAD',
      redirect: 'manual',
      signal: AbortSignal.timeout(6000),
    });
    httpsReachable = true;
    httpStatus = response.status;
    headers = headerNames.map((name) => {
      const val = response.headers.get(name);
      return { name, present: Boolean(val), value: val };
    });
  } catch {
    httpsReachable = false;
  }

  const tlsInfo = httpsReachable ? await probeTlsCertificate(domain) : { validTo: null, issuer: null };

  const headerPassed = headers.filter((h) => h.present).length;
  const passedChecks =
    headerPassed + (httpsReachable ? 1 : 0) + (hasSpf ? 1 : 0) + (hasDmarc ? 1 : 0) + (ipMatches.length === 0 ? 1 : 0);
  const totalChecks = headers.length + 4;

  return {
    domain,
    auditedAt: new Date().toISOString(),
    resolvedIps,
    ipMatches,
    mxRecords: mxRecords.slice(0, 5),
    hasSpf,
    hasDmarc,
    httpsReachable,
    httpStatus,
    tlsValidTo: tlsInfo.validTo,
    tlsIssuer: tlsInfo.issuer,
    headers,
    passedChecks,
    totalChecks,
  };
}

const PLAYBOOK_TEMPLATES: Record<
  string,
  { title: string; severity: SeverityLevel; steps: Array<{ title: string; guidance: string }> }
> = {
  'cisa-kev-triage': {
    title: 'CISA KEV Emergency Patch & Exposure Triage',
    severity: 'CRITICAL',
    steps: [
      {
        title: 'Verify Asset Inventory Exposure',
        guidance: 'Cross-check affected vendor/product and package versions across production hosts and SBOMs.',
      },
      {
        title: 'Apply Mitigations or Vendor Patch',
        guidance: 'Deploy vendor patch or apply CISA-mandated compensating controls prior to the federal due date.',
      },
      {
        title: 'Hunt for Post-Exploitation Indicators',
        guidance: 'Review ingress/egress logs and EDR telemetry for anomalous processes or C2 callbacks.',
      },
      {
        title: 'Confirm Remediation & Close Incident',
        guidance: 'Re-run OSV/NVD verification scan and document closure evidence.',
      },
    ],
  },
  'c2-ip-containment': {
    title: 'Malicious C2 IP Egress Containment',
    severity: 'CRITICAL',
    steps: [
      {
        title: 'Block Indicator at Perimeter Firewall & DNS',
        guidance: 'Push matched Feodo Tracker / Emerging Threats / Spamhaus DROP indicators to egress deny lists.',
      },
      {
        title: 'Isolate Communicating Internal Endpoints',
        guidance: 'Identify internal source IPs from NetFlow/firewall logs and quarantine affected hosts.',
      },
      {
        title: 'Rotate Exposed Credentials & Session Tokens',
        guidance: 'Revoke active sessions, API tokens, and service credentials accessible from the host.',
      },
      {
        title: 'Validate Zero Remaining Beacons',
        guidance: 'Monitor egress telemetry for 24 hours to confirm containment.',
      },
    ],
  },
  'domain-posture-hardening': {
    title: 'Domain Security Headers & Email Auth Remediation',
    severity: 'MEDIUM',
    steps: [
      {
        title: 'Enforce Strict-Transport-Security & CSP',
        guidance: 'Configure HSTS max-age >= 31536000 and deploy a restrictive Content-Security-Policy header.',
      },
      {
        title: 'Publish SPF and DMARC Enforcement Records',
        guidance: 'Add DNS TXT SPF record and _dmarc policy (p=quarantine or p=reject) to mitigate spoofing.',
      },
      {
        title: 'Verify Clickjacking & MIME Sniffing Guards',
        guidance: 'Ensure X-Frame-Options and X-Content-Type-Options: nosniff are returned on all routes.',
      },
      {
        title: 'Re-Audit Public Domain Posture',
        guidance: 'Run the Sentinel Audit passive domain check to confirm all posture checks pass.',
      },
    ],
  },
};

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', lastSync: feedCache.lastSync });
  });

  app.get('/api/overview', async (_req, res) => {
    await refreshAllFeeds(false);
    res.json(buildOverview());
  });

  app.get('/api/feeds', async (_req, res) => {
    await refreshAllFeeds(false);
    const payload: ThreatFeedsPayload = {
      kev: feedCache.kev.slice(0, 200),
      nvd: feedCache.nvd,
      feodo: feedCache.feodo.slice(0, 200),
      emergingThreats: feedCache.emergingThreats.slice(0, 200),
      spamhausDrop: feedCache.spamhausDrop.slice(0, 200),
      enterprise: {
        misp: feedCache.misp,
        crowdstrike: feedCache.crowdstrike,
        threatfox: feedCache.threatfox,
      },
      connectors: feedCache.connectors,
      lastSync: feedCache.lastSync,
    };
    res.json(payload);
  });

  app.post('/api/feeds/refresh', async (_req, res) => {
    await refreshAllFeeds(true);
    res.json(buildOverview());
  });

  app.get('/api/correlate', async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    if (!q || q.length > 160) {
      res.status(400).json({ error: 'Provide a query between 1 and 160 characters.' });
      return;
    }
    await refreshAllFeeds(false);
    const matches = correlateQueryAgainstCache(q);

    // If query is an exact CVE ID and wasn't in the 14-day NVD cache, fetch that specific CVE live from NVD
    if (/^CVE-\d{4}-\d{4,}$/i.test(q) && !matches.some((m) => m.category === 'NVD')) {
      try {
        const headers: Record<string, string> = { Accept: 'application/json' };
        if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
        const nvdRes = await fetch(
          `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(q.toUpperCase())}`,
          { headers, signal: AbortSignal.timeout(8000) }
        );
        if (nvdRes.ok) {
          const nvdJson = (await nvdRes.json()) as {
            vulnerabilities?: Array<{
              cve?: {
                id?: string;
                published?: string;
                descriptions?: Array<{ lang?: string; value?: string }>;
                metrics?: {
                  cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
                };
              };
            }>;
          };
          const cve = nvdJson.vulnerabilities?.[0]?.cve;
          if (cve?.id) {
            const metric = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
            const score = typeof metric?.baseScore === 'number' ? metric.baseScore : null;
            matches.unshift({
              source: 'NIST NVD 2.0 (Live Lookup)',
              category: 'NVD',
              severity: normalizeSeverity(metric?.baseSeverity, score),
              title: `${cve.id}${score !== null ? ` (CVSS ${score.toFixed(1)})` : ''}`,
              detail: cve.descriptions?.find((d) => d.lang === 'en')?.value?.slice(0, 260) ?? 'Published CVE record.',
              timestamp: String(cve.published ?? '').slice(0, 10),
            });
          }
        }
      } catch {
        // Ignore transient lookup error if KEV already returned
      }
    }

    res.json({ query: q, matchedCount: matches.length, matches });
  });

  app.post('/api/osv/query', async (req, res) => {
    const packageName = typeof req.body?.packageName === 'string' ? req.body.packageName.trim() : '';
    const ecosystem = typeof req.body?.ecosystem === 'string' ? req.body.ecosystem.trim() : 'npm';
    const version = typeof req.body?.version === 'string' ? req.body.version.trim() : undefined;

    if (!packageName || packageName.length > 120) {
      res.status(400).json({ error: 'Valid package name is required.' });
      return;
    }

    try {
      await refreshAllFeeds(false);
      const result = await queryOsvLive(packageName, ecosystem, version);
      res.json(result);
    } catch (err) {
      res.status(502).json({ error: err instanceof Error ? err.message : 'OSV query failed' });
    }
  });

  app.get('/api/assets', async (_req, res) => {
    const state = await readWorkspaceState();
    res.json({ assets: state.assets });
  });

  app.post('/api/assets', async (req, res) => {
    const kind = req.body?.kind === 'package' ? 'package' : req.body?.kind === 'domain' ? 'domain' : null;
    const label = typeof req.body?.label === 'string' ? req.body.label.trim() : '';
    const ecosystem = typeof req.body?.ecosystem === 'string' ? req.body.ecosystem.trim() : 'npm';
    const version = typeof req.body?.version === 'string' ? req.body.version.trim() : undefined;

    if (!kind || !label || label.length > 140) {
      res.status(400).json({ error: 'Valid asset kind and label are required.' });
      return;
    }

    await refreshAllFeeds(false);
    const asset: MonitoredAsset = {
      id: crypto.randomUUID(),
      kind,
      label,
      ecosystem: kind === 'package' ? ecosystem : undefined,
      version: kind === 'package' && version ? version : undefined,
      createdAt: new Date().toISOString(),
      lastAuditedAt: null,
    };

    try {
      if (kind === 'domain') {
        const audit = await runPassiveDomainAudit(label);
        asset.label = audit.domain;
        asset.domainAudit = audit;
        asset.lastAuditedAt = audit.auditedAt;
      } else {
        const pkgAudit = await queryOsvLive(label, ecosystem, version);
        asset.packageAudit = pkgAudit;
        asset.lastAuditedAt = pkgAudit.auditedAt;
      }
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Asset verification failed' });
      return;
    }

    const state = await readWorkspaceState();
    state.assets.unshift(asset);
    await writeWorkspaceState(state);
    res.status(201).json({ asset });
  });

  app.post('/api/assets/:id/audit', async (req, res) => {
    const id = req.params.id;
    const state = await readWorkspaceState();
    const asset = state.assets.find((a) => a.id === id);
    if (!asset) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    await refreshAllFeeds(false);
    try {
      if (asset.kind === 'domain') {
        asset.domainAudit = await runPassiveDomainAudit(asset.label);
        asset.lastAuditedAt = asset.domainAudit.auditedAt;
      } else {
        asset.packageAudit = await queryOsvLive(asset.label, asset.ecosystem ?? 'npm', asset.version);
        asset.lastAuditedAt = asset.packageAudit.auditedAt;
      }
      asset.auditError = undefined;
      await writeWorkspaceState(state);
      res.json({ asset });
    } catch (err) {
      asset.auditError = err instanceof Error ? err.message : 'Re-audit failed';
      await writeWorkspaceState(state);
      res.status(502).json({ error: asset.auditError });
    }
  });

  app.delete('/api/assets/:id', async (req, res) => {
    const id = req.params.id;
    const state = await readWorkspaceState();
    const next = state.assets.filter((a) => a.id !== id);
    if (next.length === state.assets.length) {
      res.status(404).json({ error: 'Asset not found.' });
      return;
    }
    state.assets = next;
    await writeWorkspaceState(state);
    res.json({ ok: true });
  });

  app.get('/api/playbooks', async (_req, res) => {
    const state = await readWorkspaceState();
    res.json({
      templates: Object.entries(PLAYBOOK_TEMPLATES).map(([id, tpl]) => ({
        id,
        title: tpl.title,
        severity: tpl.severity,
        stepCount: tpl.steps.length,
      })),
      runs: state.playbooks,
    });
  });

  app.post('/api/playbooks', async (req, res) => {
    const templateId = typeof req.body?.templateId === 'string' ? req.body.templateId : '';
    const targetAsset = typeof req.body?.targetAsset === 'string' ? req.body.targetAsset.trim() : '';
    const tpl = PLAYBOOK_TEMPLATES[templateId];
    if (!tpl) {
      res.status(400).json({ error: 'Unknown playbook template.' });
      return;
    }
    if (!targetAsset || targetAsset.length > 160) {
      res.status(400).json({ error: 'Specify a target asset, CVE, or indicator.' });
      return;
    }

    const now = new Date().toISOString();
    const run: PlaybookRun = {
      id: crypto.randomUUID(),
      templateId,
      title: tpl.title,
      severity: tpl.severity,
      targetAsset,
      status: 'active',
      createdAt: now,
      updatedAt: now,
      notes: '',
      steps: tpl.steps.map((step, idx) => ({
        id: `step-${idx + 1}`,
        title: step.title,
        guidance: step.guidance,
        completed: false,
        completedAt: null,
      })),
    };

    const state = await readWorkspaceState();
    state.playbooks.unshift(run);
    await writeWorkspaceState(state);
    res.status(201).json({ run });
  });

  app.patch('/api/playbooks/:id', async (req, res) => {
    const state = await readWorkspaceState();
    const run = state.playbooks.find((r) => r.id === req.params.id);
    if (!run) {
      res.status(404).json({ error: 'Playbook run not found.' });
      return;
    }

    if (typeof req.body?.stepId === 'string' && typeof req.body?.completed === 'boolean') {
      const step = run.steps.find((s) => s.id === req.body.stepId);
      if (step) {
        step.completed = req.body.completed;
        step.completedAt = req.body.completed ? new Date().toISOString() : null;
      }
    }

    if (typeof req.body?.notes === 'string') {
      run.notes = req.body.notes.slice(0, 2000);
    }

    run.status = run.steps.every((s) => s.completed) ? 'resolved' : 'active';
    run.updatedAt = new Date().toISOString();
    await writeWorkspaceState(state);
    res.json({ run });
  });

  app.delete('/api/playbooks/:id', async (req, res) => {
    const state = await readWorkspaceState();
    state.playbooks = state.playbooks.filter((r) => r.id !== req.params.id);
    await writeWorkspaceState(state);
    res.json({ ok: true });
  });

  app.get('/api/alerts', async (_req, res) => {
    const state = await readWorkspaceState();
    res.json({
      discordEnvConfigured: Boolean(process.env.DISCORD_WEBHOOK_URL?.trim()),
      alerts: state.alertHistory,
    });
  });

  app.post('/api/alerts/discord', async (req, res) => {
    const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
    const severity = normalizeSeverity(typeof req.body?.severity === 'string' ? req.body.severity : 'HIGH', null);
    const customWebhook = typeof req.body?.webhookUrl === 'string' ? req.body.webhookUrl.trim() : '';

    if (!title || !description) {
      res.status(400).json({ error: 'Alert title and description are required.' });
      return;
    }

    const rawWebhook = customWebhook || process.env.DISCORD_WEBHOOK_URL?.trim() || '';
    if (!rawWebhook) {
      res.status(400).json({ error: 'No Discord webhook URL provided or configured in DISCORD_WEBHOOK_URL.' });
      return;
    }

    let validatedWebhook: URL;
    try {
      validatedWebhook = validateDiscordWebhookUrl(rawWebhook);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid webhook URL' });
      return;
    }

    const colorMap: Record<SeverityLevel, number> = {
      CRITICAL: 0xdc2626,
      HIGH: 0xd97706,
      MEDIUM: 0xeab308,
      LOW: 0x3b82f6,
      INFO: 0x64748b,
    };

    const payload = {
      username: 'Sentinel Audit',
      embeds: [
        {
          title: `[${severity}] ${title.slice(0, 200)}`,
          description: description.slice(0, 1800),
          color: colorMap[severity],
          timestamp: new Date().toISOString(),
          footer: { text: 'Sentinel Audit · Defensive Incident Notification' },
        },
      ],
    };

    let statusCode: number | null = null;
    let success = false;
    let detail = '';

    try {
      const discordRes = await fetch(validatedWebhook.toString(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(8000),
      });
      statusCode = discordRes.status;
      success = discordRes.ok;
      detail = discordRes.ok
        ? `Delivered to Discord (${discordRes.status})`
        : `Discord rejected payload (${discordRes.status})`;
    } catch (err) {
      detail = err instanceof Error ? err.message : 'Webhook request failed';
    }

    const record: AlertDispatchRecord = {
      id: crypto.randomUUID(),
      channel: 'Discord',
      title: title.slice(0, 120),
      severity,
      sentAt: new Date().toISOString(),
      success,
      statusCode,
      detail,
    };

    const state = await readWorkspaceState();
    state.alertHistory.unshift(record);
    state.alertHistory = state.alertHistory.slice(0, 50);
    await writeWorkspaceState(state);

    if (!success) {
      res.status(502).json({ error: detail, record });
      return;
    }
    res.status(201).json({ record });
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Sentinel Audit server listening on http://0.0.0.0:${PORT}`);
    // Pre-warm public feeds asynchronously
    refreshAllFeeds(false).catch(() => {});
  });
}

startServer();
