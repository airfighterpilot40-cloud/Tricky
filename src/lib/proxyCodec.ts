export function encodeProxyTarget(url: string): string {
  const bytes = new TextEncoder().encode(url);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeProxyTarget(token: string): string | null {
  try {
    const cleaned = token.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = (4 - (cleaned.length % 4)) % 4;
    const padded = cleaned + '='.repeat(padLen);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    const decoded = new TextDecoder().decode(bytes);
    if (!decoded) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function resolveLaunchInput(rawInput: string): {
  targetUrl: string;
  isSearch: boolean;
  displayLabel: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      targetUrl: 'https://example.com/',
      isSearch: false,
      displayLabel: 'example.com',
    };
  }

  // Already has http(s) scheme
  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = new URL(trimmed);
    return {
      targetUrl: parsed.toString(),
      isSearch: false,
      displayLabel: parsed.hostname,
    };
  }

  // Looks like a domain name (no spaces, contains a dot, valid domain-like characters)
  const looksLikeDomain =
    !/\s/.test(trimmed) &&
    /^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#].*)?$/i.test(trimmed);

  if (looksLikeDomain) {
    const parsed = new URL(`https://${trimmed}`);
    return {
      targetUrl: parsed.toString(),
      isSearch: false,
      displayLabel: parsed.hostname,
    };
  }

  // Plain text routes as a DuckDuckGo HTML search through the proxy
  const searchUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(trimmed)}`;
  return {
    targetUrl: searchUrl,
    isSearch: true,
    displayLabel: `Search: ${trimmed}`,
  };
}
