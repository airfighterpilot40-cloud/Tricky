import { useEffect, useState, type FormEvent } from 'react';
import { ArrowRight, Globe, Search } from 'lucide-react';
import { TopBar } from './components/TopBar';
import { ProofSection } from './components/ProofSection';
import { SiteDirectorySection } from './components/SiteDirectorySection';
import { FaqSection } from './components/FaqSection';
import { POPULAR_SHORTCUTS } from './data/sitesData';

const RELAY_STORAGE_KEY = 'tb_relay_base';

function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  if (!/^https?:\/\//i.test(trimmed)) return '';
  try {
    const parsed = new URL(trimmed);
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
  } catch {
    return '';
  }
}

export default function App() {
  const [launchInput, setLaunchInput] = useState('');
  const [launchMode, setLaunchMode] = useState<'strict' | 'interactive'>('strict');
  const [inputError, setInputError] = useState('');
  const [isRedirecting, setIsRedirecting] = useState(false);

  const [apiBase, setApiBase] = useState(() => {
    try {
      return normalizeBaseUrl(window.localStorage.getItem(RELAY_STORAGE_KEY) || '');
    } catch {
      return '';
    }
  });
  const [relayDraft, setRelayDraft] = useState(apiBase);
  const [backendReady, setBackendReady] = useState<boolean | null>(null);
  const [showRelayConfig, setShowRelayConfig] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const probeUrl = apiBase ? `${apiBase}/api/health` : '/api/health';

    fetch(probeUrl, { method: 'GET' })
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (cancelled) return;
        setBackendReady(Boolean(data && (data.ok || data.status === 'ok')));
      })
      .catch(() => {
        if (cancelled) return;
        setBackendReady(false);
      });

    return () => {
      cancelled = true;
    };
  }, [apiBase]);

  const formAction = apiBase ? `${apiBase}/go` : '/go';

  const launchTarget = (url: string) => {
    if (backendReady === false && !apiBase) {
      setInputError('Static preview detected. Connect a running TrickyBird server below.');
      setShowRelayConfig(true);
      return;
    }
    setInputError('');
    setIsRedirecting(true);
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = formAction;
    const qInput = document.createElement('input');
    qInput.type = 'hidden';
    qInput.name = 'q';
    qInput.value = url;
    const mInput = document.createElement('input');
    mInput.type = 'hidden';
    mInput.name = 'mode';
    mInput.value = launchMode;
    form.appendChild(qInput);
    form.appendChild(mInput);
    document.body.appendChild(form);
    form.submit();
  };

  const handleHeroSubmit = (event: FormEvent) => {
    if (backendReady === false && !apiBase) {
      event.preventDefault();
      setInputError('Static preview detected. Connect a running TrickyBird server below.');
      setShowRelayConfig(true);
      return;
    }
    setInputError('');
    if (!launchInput.trim()) {
      event.preventDefault();
      launchTarget('https://example.com/');
      return;
    }
    setIsRedirecting(true);
  };

  const handleSaveRelay = (event: FormEvent) => {
    event.preventDefault();
    const cleaned = normalizeBaseUrl(relayDraft);
    if (relayDraft.trim() && !cleaned) {
      setInputError('Enter a valid http:// or https:// server origin.');
      return;
    }
    setInputError('');
    setApiBase(cleaned);
    setRelayDraft(cleaned);
    setBackendReady(null);
    try {
      if (cleaned) {
        window.localStorage.setItem(RELAY_STORAGE_KEY, cleaned);
      } else {
        window.localStorage.removeItem(RELAY_STORAGE_KEY);
      }
    } catch {
      // ignore storage errors
    }
  };

  const isUrlPreview =
    launchInput.trim().length > 0 &&
    (/^https?:\/\//i.test(launchInput.trim()) ||
      (!/\s/.test(launchInput.trim()) &&
        /^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#].*)?$/i.test(launchInput.trim())));

  return (
    <div className="min-h-screen flex flex-col bg-[#FAFAFA] text-[#111111]">
      <TopBar
        onLaunchDefault={() => launchTarget('https://example.com/')}
        onGoHome={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
      />

      <main className="flex-1">
        {/* Centered Minimalist Launch Box */}
        <section className="py-20 sm:py-28">
          <div className="max-w-2xl mx-auto px-5 text-center">
            <h1
              className="font-display font-semibold tracking-tight text-neutral-950 leading-[1.08] mb-3"
              style={{ fontSize: 'clamp(2.25rem, 5vw, 3.25rem)', textWrap: 'balance' }}
            >
              No app, no VPN.
            </h1>
            <p className="text-sm sm:text-base text-neutral-500 mb-8 max-w-md mx-auto">
              Open public websites and private searches through one server-side tab.
            </p>

            <form
              action={formAction}
              method="POST"
              onSubmit={handleHeroSubmit}
              className="bg-white border border-neutral-300 rounded-xl p-1.5 focus-within:border-[#0B5FFF] transition-colors flex flex-col sm:flex-row gap-1.5"
            >
              <input type="hidden" name="mode" value={launchMode} />
              <div className="flex-1 flex items-center gap-2.5 px-3 min-w-0">
                {launchInput.trim() && !isUrlPreview ? (
                  <Search className="w-4 h-4 text-neutral-400 shrink-0" />
                ) : (
                  <Globe className="w-4 h-4 text-neutral-400 shrink-0" />
                )}
                <label htmlFor="hero-launch-input" className="sr-only">
                  Enter a website address or search query
                </label>
                <input
                  id="hero-launch-input"
                  name="q"
                  type="text"
                  value={launchInput}
                  onChange={(e) => {
                    setLaunchInput(e.target.value);
                    if (inputError) setInputError('');
                  }}
                  placeholder="URL or search query…"
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full h-11 bg-transparent text-sm sm:text-base text-neutral-950 placeholder:text-neutral-400 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={isRedirecting}
                className="h-11 px-6 rounded-lg bg-[#0B5FFF] hover:bg-[#0847C4] disabled:opacity-75 text-white text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer inline-flex items-center justify-center gap-1.5"
              >
                {isRedirecting ? 'Opening…' : 'Go'}
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>

            {/* Minimal Mode Switch */}
            <div className="mt-4 flex flex-wrap items-center justify-center gap-3 text-xs">
              <div
                role="group"
                aria-label="Proxy isolation mode"
                className="inline-flex items-center border border-neutral-200 bg-white rounded-lg p-0.5"
              >
                <button
                  type="button"
                  onClick={() => setLaunchMode('strict')}
                  className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    launchMode === 'strict'
                      ? 'bg-neutral-950 text-white font-medium'
                      : 'text-neutral-500 hover:text-neutral-950'
                  }`}
                >
                  Strict
                </button>
                <button
                  type="button"
                  onClick={() => setLaunchMode('interactive')}
                  className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    launchMode === 'interactive'
                      ? 'bg-neutral-950 text-white font-medium'
                      : 'text-neutral-500 hover:text-neutral-950'
                  }`}
                >
                  Interactive
                </button>
              </div>
              <span className="text-neutral-500">
                {launchMode === 'strict'
                  ? 'No target scripts · opaque /r/ paths'
                  : 'Site scripts inside server-only sandbox'}
              </span>
            </div>

            {inputError && (
              <p className="mt-3 text-xs text-red-600">{inputError}</p>
            )}

            {/* Static GitHub Pages Fallback Notice */}
            {backendReady === false && (
              <div className="mt-5 text-xs text-neutral-500">
                <span>GitHub Pages serves the static UI only. </span>
                <button
                  type="button"
                  onClick={() => setShowRelayConfig((prev) => !prev)}
                  className="text-neutral-900 underline underline-offset-4 cursor-pointer"
                >
                  {showRelayConfig ? 'Hide server setting' : 'Connect a Node relay'}
                </button>
              </div>
            )}

            {showRelayConfig && (
              <form
                onSubmit={handleSaveRelay}
                className="mt-3 flex flex-col sm:flex-row gap-2 max-w-md mx-auto"
              >
                <label htmlFor="relay-origin-input" className="sr-only">
                  Self-hosted TrickyBird server URL
                </label>
                <input
                  id="relay-origin-input"
                  type="url"
                  value={relayDraft}
                  onChange={(e) => setRelayDraft(e.target.value)}
                  placeholder="https://your-relay.example.com"
                  className="flex-1 h-9 px-3 rounded-lg bg-white border border-neutral-300 text-xs font-mono text-neutral-900 focus:outline-none focus:border-[#0B5FFF]"
                />
                <button
                  type="submit"
                  className="h-9 px-4 rounded-lg border border-neutral-300 bg-white hover:border-neutral-900 text-xs font-medium text-neutral-900 cursor-pointer whitespace-nowrap"
                >
                  Save
                </button>
              </form>
            )}

            {/* Minimal Shortcuts */}
            <div className="mt-8 flex flex-wrap items-center justify-center gap-x-5 gap-y-2 text-xs">
              {POPULAR_SHORTCUTS.map((site) => (
                <form key={site.label} action={formAction} method="POST" className="inline">
                  <input type="hidden" name="q" value={site.url} />
                  <input type="hidden" name="mode" value={launchMode} />
                  <button
                    type="submit"
                    className="text-neutral-500 hover:text-neutral-950 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    {site.label}
                  </button>
                </form>
              ))}
            </div>
          </div>
        </section>

        {/* Minimal 3-Row How It Works */}
        <section id="how-it-works" className="py-16 border-t border-neutral-200">
          <div className="max-w-4xl mx-auto px-5">
            <h2 className="font-display text-xl font-semibold tracking-tight text-neutral-950 mb-6">
              How it works
            </h2>
            <div className="grid sm:grid-cols-3 gap-8 text-sm">
              <div>
                <div className="font-mono text-xs text-neutral-400 mb-2">01</div>
                <h3 className="font-medium text-neutral-950 mb-1">Enter a URL or query</h3>
                <p className="text-neutral-500 leading-relaxed">
                  Links open directly. Plain words route to DuckDuckGo HTML without leaving the server relay.
                </p>
              </div>
              <div>
                <div className="font-mono text-xs text-neutral-400 mb-2">02</div>
                <h3 className="font-medium text-neutral-950 mb-1">Server rewrites the page</h3>
                <p className="text-neutral-500 leading-relaxed">
                  Assets, forms, links, and media map to opaque numeric IDs with Referer, Origin, and Cookie omitted.
                </p>
              </div>
              <div>
                <div className="font-mono text-xs text-neutral-400 mb-2">03</div>
                <h3 className="font-medium text-neutral-950 mb-1">One isolated tab</h3>
                <p className="text-neutral-500 leading-relaxed">
                  Strict mode removes target scripts so nothing runs client-side. Switch to Interactive for script-heavy sites.
                </p>
              </div>
            </div>
          </div>
        </section>

        <ProofSection
          apiBase={apiBase}
          backendReady={backendReady}
          onLaunchUrl={launchTarget}
        />
        <SiteDirectorySection formAction={formAction} mode={launchMode} />
        <FaqSection />
      </main>

      <footer className="border-t border-neutral-200 py-8">
        <div className="max-w-4xl mx-auto px-5 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-neutral-500">
          <div className="font-display font-semibold text-neutral-900">TrickyBird</div>
          <div className="flex items-center gap-5">
            <a href="#how-it-works" className="hover:text-neutral-950 transition-colors">How</a>
            <a href="#proof" className="hover:text-neutral-950 transition-colors">Proof</a>
            <a href="#sites" className="hover:text-neutral-950 transition-colors">Sites</a>
            <a href="#faq" className="hover:text-neutral-950 transition-colors">FAQ</a>
          </div>
          <div>Public sites only</div>
        </div>
      </footer>
    </div>
  );
}
