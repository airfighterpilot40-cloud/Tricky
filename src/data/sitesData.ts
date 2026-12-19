export type SiteCategory = 'All' | 'Reference' | 'Search' | 'News' | 'Archives' | 'Developer' | 'Books';

export interface DirectorySite {
  id: string;
  name: string;
  domain: string;
  url: string;
  category: Exclude<SiteCategory, 'All'>;
  description: string;
  tier: 'Free' | 'Light';
  note: string;
}

export const POPULAR_SHORTCUTS = [
  { label: 'Example.com', url: 'https://example.com/' },
  { label: 'Wikipedia', url: 'https://en.m.wikipedia.org/wiki/Web_proxy' },
  { label: 'Hacker News', url: 'https://news.ycombinator.com/' },
  { label: 'DuckDuckGo', url: 'https://html.duckduckgo.com/html/' },
  { label: 'NPR Text', url: 'https://text.npr.org/' },
];

export const DIRECTORY_SITES: DirectorySite[] = [
  {
    id: 'example',
    name: 'Example Domain',
    domain: 'example.com',
    url: 'https://example.com/',
    category: 'Reference',
    description: 'Minimal baseline page maintained by IANA. Ideal for confirming proxy routing and headers.',
    tier: 'Free',
    note: 'Instant load · zero scripts',
  },
  {
    id: 'wikipedia',
    name: 'Wikipedia Mobile',
    domain: 'en.m.wikipedia.org',
    url: 'https://en.m.wikipedia.org/wiki/Main_Page',
    category: 'Reference',
    description: 'Full public encyclopedia articles, internal links, and search forms rewritten cleanly inside one tab.',
    tier: 'Free',
    note: 'Public articles · searchable',
  },
  {
    id: 'ddg-html',
    name: 'DuckDuckGo HTML',
    domain: 'html.duckduckgo.com',
    url: 'https://html.duckduckgo.com/html/',
    category: 'Search',
    description: 'Lightweight HTML-only search interface routed through TrickyBird with no client tracking scripts.',
    tier: 'Free',
    note: 'Default for plain-text queries',
  },
  {
    id: 'hn',
    name: 'Hacker News',
    domain: 'news.ycombinator.com',
    url: 'https://news.ycombinator.com/',
    category: 'News',
    description: 'Technology headlines, public discussions, and linked articles rendered directly inside the relay.',
    tier: 'Free',
    note: 'Fast HTML · low bandwidth',
  },
  {
    id: 'npr-text',
    name: 'NPR Text Edition',
    domain: 'text.npr.org',
    url: 'https://text.npr.org/',
    category: 'News',
    description: 'Fast, readable news edition designed for low-bandwidth browsing on restricted networks.',
    tier: 'Free',
    note: 'Clean prose · no trackers',
  },
  {
    id: 'gutenberg',
    name: 'Project Gutenberg',
    domain: 'www.gutenberg.org',
    url: 'https://www.gutenberg.org/',
    category: 'Books',
    description: 'Over 70,000 public-domain books and classic literature readable in standard HTML.',
    tier: 'Free',
    note: 'Open library · no login',
  },
  {
    id: 'info-cern',
    name: 'CERN First Website',
    domain: 'info.cern.ch',
    url: 'http://info.cern.ch/hypertext/WWW/TheProject.html',
    category: 'Archives',
    description: 'The original World Wide Web page from CERN, served over HTTP and upgraded cleanly through the proxy.',
    tier: 'Free',
    note: 'Historic archive · instant',
  },
  {
    id: 'lite-cnn',
    name: 'CNN Lite',
    domain: 'lite.cnn.com',
    url: 'https://lite.cnn.com/',
    category: 'News',
    description: 'Streamlined breaking news index with compact markup and fast round-trip times.',
    tier: 'Light',
    note: 'Text-first news feed',
  },
  {
    id: 'python-docs',
    name: 'Python Documentation',
    domain: 'docs.python.org',
    url: 'https://docs.python.org/3/',
    category: 'Developer',
    description: 'Official Python 3 standard library reference and language tutorials for study sessions.',
    tier: 'Free',
    note: 'Reference docs · static HTML',
  },
  {
    id: 'ietf-rfc',
    name: 'RFC Editor',
    domain: 'www.rfc-editor.org',
    url: 'https://www.rfc-editor.org/',
    category: 'Developer',
    description: 'Technical Internet standards including HTTP, TLS, DNS, and proxy specification documents.',
    tier: 'Free',
    note: 'Standards index · searchable',
  },
  {
    id: 'wiktionary',
    name: 'Wiktionary',
    domain: 'en.m.wiktionary.org',
    url: 'https://en.m.wiktionary.org/wiki/Wiktionary:Main_Page',
    category: 'Reference',
    description: 'Open dictionary and etymology lookup accessible without direct domain exposure.',
    tier: 'Free',
    note: 'Public dictionary · fast',
  },
  {
    id: 'frogfind',
    name: 'FrogFind',
    domain: 'frogfind.com',
    url: 'http://frogfind.com/',
    category: 'Search',
    description: 'Minimalist reader-friendly search gateway tailored for lightweight HTML-only browsing.',
    tier: 'Light',
    note: 'Ultra-light search',
  },
];

export const SITE_CATEGORIES: SiteCategory[] = [
  'All',
  'Reference',
  'Search',
  'News',
  'Archives',
  'Developer',
  'Books',
];

export interface FaqEntry {
  question: string;
  answer: string;
}

export const FAQ_ITEMS: FaqEntry[] = [
  {
    question: 'How is TrickyBird different from a VPN?',
    answer:
      'A VPN installs software on your device and tunnels all network traffic across every app. TrickyBird runs strictly inside one browser tab with nothing to install—only the page you open inside the proxy routes through the relay server, leaving the rest of your browser untouched.',
  },
  {
    question: 'Do I need an account or extension to use it?',
    answer:
      'No. Free browsing works immediately with no sign-up, password, or browser extension. Type a web address or plain-text search into the launch box and press Go to open it inside a single encoded tab.',
  },
  {
    question: 'Does it work on managed school or office devices?',
    answer:
      'Yes, where standard web browsing is allowed. Because TrickyBird runs purely as a website with no downloadable executables or admin privileges required, it works inside ordinary Chromium, Safari, and Firefox tabs.',
  },
  {
    question: 'What happens when I enter words instead of a URL?',
    answer:
      'Any input that does not look like a web address automatically routes as a DuckDuckGo HTML search through the proxy. Your search query is encoded inside the proxy link instead of sent directly from your browser.',
  },
  {
    question: 'What does the Proof test verify?',
    answer:
      'The Proof section runs a live server inspection showing three checks: your opaque numeric /r/ vault path, the data-tb-session attribute stamped on the rewritten HTML source, and the omitted outbound headers confirming Referer, Origin, and Cookie values are never forwarded.',
  },
  {
    question: 'What logs are kept and for how long?',
    answer:
      'Minimal operational logs hold only a truncated IP prefix (such as 203.0.x.x), the destination hostname, HTTP status, and timestamp—never full client IPs, page contents, cookies, or search queries. Entries expire automatically after 48 hours.',
  },
  {
    question: 'Can TrickyBird bypass paywalls, DRM video, or private logins?',
    answer:
      'No. TrickyBird is designed for reading and searching public open-web sites. Sites that rely on strict bot verification, encrypted DRM streams, paid subscriptions, or WebRTC peer connections are outside what a single-tab web proxy handles.',
  },
  {
    question: 'Why does a page show a Switch to Interactive Mode notice?',
    answer:
      'Strict mode removes third-party JavaScript so pages cannot run code inside your browser. If a modern site relies entirely on scripts to paint its screen, TrickyBird detects the empty shell and offers a one-click switch to Interactive mode instead of showing a blank or black screen.',
  },
];
