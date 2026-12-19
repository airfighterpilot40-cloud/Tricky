import { useState, type FormEvent } from 'react';
import { Check, Copy, ExternalLink, RefreshCw } from 'lucide-react';

interface InspectResult {
  ok: boolean;
  hostname?: string;
  sessionId?: string;
  proxyPath?: string;
  dataTbHostTag?: string;
  statusCode?: number;
  contentType?: string;
  bytes?: number;
  latencyMs?: number;
  rewrittenCount?: number;
  strippedScriptsCount?: number;
  redirectChain?: string[];
  outboundHeaders?: Record<string, string>;
  strippedHeaders?: string[];
  enforcedCsp?: string;
  sampleSource?: string;
  error?: string;
}

interface LogEntry {
  id: string;
  timestamp: string;
  truncatedIp: string;
  hostname: string;
  status: number;
  contentType: string;
  rewrittenLinks: number;
}

interface LogsResponse {
  retentionHours: number;
  entries: LogEntry[];
}

interface ProofSectionProps {
  apiBase: string;
  backendReady: boolean | null;
  onLaunchUrl: (url: string) => void;
}

function joinApi(base: string, path: string): string {
  return base ? `${base.replace(/\/+$/, '')}${path}` : path;
}

export function ProofSection({ apiBase, backendReady, onLaunchUrl }: ProofSectionProps) {
  const [testUrl, setTestUrl] = useState('https://example.com/');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<InspectResult | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsData, setLogsData] = useState<LogsResponse | null>(null);

  const normalizedForPreview = (() => {
    const trimmed = testUrl.trim() || 'https://example.com/';
    return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  })();

  const runProofCheck = async (event?: FormEvent) => {
    if (event) event.preventDefault();
    if (backendReady === false && !apiBase) {
      setResult({
        ok: false,
        error: 'No proxy server connected. Point to a running TrickyBird Node server above to run live checks.',
      });
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(joinApi(apiBase, '/api/inspect'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: normalizedForPreview }),
      });
      const data = (await res.json()) as InspectResult;
      setResult(data);
      if (logsOpen) {
        void fetchLogs();
      }
    } catch {
      setResult({ ok: false, error: 'Could not reach the inspection endpoint.' });
    } finally {
      setLoading(false);
    }
  };

  const fetchLogs = async () => {
    setLogsLoading(true);
    try {
      const res = await fetch(joinApi(apiBase, '/api/logs'));
      const data = (await res.json()) as LogsResponse;
      setLogsData(data);
    } catch {
      setLogsData(null);
    } finally {
      setLogsLoading(false);
    }
  };

  const handleToggleLogs = () => {
    const next = !logsOpen;
    setLogsOpen(next);
    if (next) {
      void fetchLogs();
    }
  };

  const fullProxyUrl = result?.proxyPath ? joinApi(apiBase || window.location.origin, result.proxyPath) : '';

  const handleCopyPath = async () => {
    if (!fullProxyUrl) return;
    try {
      await navigator.clipboard.writeText(fullProxyUrl);
      setCopiedToken(true);
      window.setTimeout(() => setCopiedToken(false), 1800);
    } catch {
      setCopiedToken(false);
    }
  };

  return (
    <section id="proof" className="py-16 border-t border-neutral-200">
      <div className="max-w-4xl mx-auto px-5">
        <div className="mb-6">
          <h2 className="font-display text-xl font-semibold tracking-tight text-neutral-950 mb-1.5">
            Proof
          </h2>
          <p className="text-sm text-neutral-500">
            Inspect the opaque server path, session stamp, and stripped headers for any public URL.
          </p>
        </div>

        <form onSubmit={(e) => void runProofCheck(e)} className="flex flex-col sm:flex-row gap-2 mb-6">
          <label htmlFor="proof-url-input" className="sr-only">
            Public URL to inspect
          </label>
          <input
            id="proof-url-input"
            type="text"
            value={testUrl}
            onChange={(e) => setTestUrl(e.target.value)}
            placeholder="https://example.com/"
            className="flex-1 h-10 px-3.5 rounded-lg bg-white border border-neutral-300 text-sm font-mono text-neutral-900 focus:outline-none focus:border-[#0B5FFF] transition-colors"
          />
          <button
            type="submit"
            disabled={loading}
            className="h-10 px-5 rounded-lg bg-neutral-950 hover:bg-neutral-800 disabled:opacity-60 text-white text-sm font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors flex items-center justify-center gap-2"
          >
            {loading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
            {loading ? 'Checking…' : 'Check URL'}
          </button>
        </form>

        {result && !result.ok && (
          <p className="mb-6 text-sm text-red-600">{result.error}</p>
        )}

        <div className="divide-y divide-neutral-200 border-t border-b border-neutral-200 text-sm">
          <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <div className="text-neutral-900 font-medium">Opaque vault path</div>
              <div className="text-xs text-neutral-500">No plaintext destination or Base64 in browser bar</div>
            </div>
            <div className="flex items-center gap-3 font-mono text-xs text-neutral-800">
              <span>{result?.ok && result.proxyPath ? result.proxyPath : '/r/(12-digit-id)'}</span>
              {result?.ok && result.proxyPath && (
                <>
                  <button
                    type="button"
                    onClick={() => void handleCopyPath()}
                    className="text-neutral-500 hover:text-neutral-950 cursor-pointer inline-flex items-center gap-1"
                    title="Copy link"
                  >
                    {copiedToken ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                  <a
                    href={joinApi(apiBase, result.proxyPath)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-[#0B5FFF] hover:text-[#0847C4] inline-flex items-center gap-1"
                    title="Open tab"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </>
              )}
            </div>
          </div>

          <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <div className="text-neutral-900 font-medium">Session stamp</div>
              <div className="text-xs text-neutral-500">
                {result?.ok
                  ? `HTTP ${result.statusCode} · ${result.rewrittenCount} links rewritten · ${result.bytes ? Math.round(result.bytes / 1024) : 0} KB · ${result.latencyMs} ms`
                  : 'Rewritten HTML carries only an opaque session ID'}
              </div>
            </div>
            <code className="font-mono text-xs text-neutral-700 break-all">
              {result?.ok && result.dataTbHostTag ? result.dataTbHostTag : 'data-tb-session="…"'}
            </code>
          </div>

          <div className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <div className="text-neutral-900 font-medium">Isolation headers</div>
              <div className="text-xs text-neutral-500">
                Referer, Origin, and Cookie omitted on every server fetch
              </div>
            </div>
            <div className="font-mono text-xs text-neutral-700 tabular-nums">
              {result?.ok
                ? `${result.strippedScriptsCount ?? 0} scripts stripped · connect-src 'none'`
                : `connect-src 'none' · worker-src 'none'`}
            </div>
          </div>
        </div>

        {result?.ok && result.sampleSource && (
          <div className="mt-5">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs text-neutral-500">Source excerpt ({result.hostname})</span>
              <button
                type="button"
                onClick={() => {
                  if (result.proxyPath) {
                    window.location.assign(joinApi(apiBase, result.proxyPath));
                  } else {
                    onLaunchUrl(normalizedForPreview);
                  }
                }}
                className="text-xs font-medium text-[#0B5FFF] hover:text-[#0847C4] cursor-pointer"
              >
                Open tab
              </button>
            </div>
            <pre className="bg-white border border-neutral-200 rounded-lg p-3.5 text-xs font-mono text-neutral-700 overflow-x-auto leading-relaxed">
              {result.sampleSource}
            </pre>
          </div>
        )}

        <div className="mt-6 flex items-center justify-between gap-4">
          <p className="text-xs text-neutral-500">
            Truncated IP prefixes and hostnames only, cleared after 48 hours.
          </p>
          <button
            type="button"
            onClick={handleToggleLogs}
            className="text-xs font-medium text-neutral-700 hover:text-neutral-950 underline underline-offset-4 cursor-pointer whitespace-nowrap"
          >
            {logsOpen ? 'Hide log' : 'View log'}
          </button>
        </div>

        {logsOpen && (
          <div className="mt-4 border border-neutral-200 rounded-lg bg-white overflow-x-auto">
            {logsLoading ? (
              <p className="p-3.5 text-xs text-neutral-500">Loading…</p>
            ) : logsData && logsData.entries.length > 0 ? (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-neutral-200 text-neutral-500 font-medium">
                    <th className="py-2.5 px-3.5">UTC</th>
                    <th className="py-2.5 px-3.5">Prefix</th>
                    <th className="py-2.5 px-3.5">Host</th>
                    <th className="py-2.5 px-3.5 text-right">Status</th>
                    <th className="py-2.5 px-3.5 text-right">Links</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-neutral-100 font-mono tabular-nums text-neutral-800">
                  {logsData.entries.map((entry) => (
                    <tr key={entry.id}>
                      <td className="py-2 px-3.5 whitespace-nowrap text-neutral-500">
                        {new Date(entry.timestamp).toISOString().slice(11, 19)}
                      </td>
                      <td className="py-2 px-3.5 whitespace-nowrap">{entry.truncatedIp}</td>
                      <td className="py-2 px-3.5 whitespace-nowrap">{entry.hostname}</td>
                      <td className="py-2 px-3.5 whitespace-nowrap text-right">{entry.status}</td>
                      <td className="py-2 px-3.5 whitespace-nowrap text-right">{entry.rewrittenLinks}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="p-3.5 text-xs text-neutral-500">
                No entries recorded yet.
              </p>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
