const DEFAULT_CONNECT_ORIGINS = [
  "https://cardano-preprod.blockfrost.io",
  "https://preprod.koios.rest",
  "https://preprod.gomaestro-api.org",
];

/**
 * Validates and normalizes an extra connect-src origin for strict CSP.
 * Allows https:// origins or local development http://(localhost|127.0.0.1).
 */
export function normalizeConnectOrigin(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || /[\s;,'"]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    const isLocalHttp =
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
    if (parsed.protocol !== "https:" && !isLocalHttp) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function parseExtraConnectOrigins(rawList: string | undefined): string[] {
  if (!rawList) return [];
  const seen = new Set<string>();
  for (const entry of rawList.split(/[,\s]+/)) {
    const normalized = normalizeConnectOrigin(entry);
    if (normalized) seen.add(normalized);
  }
  return [...seen];
}

export function buildCspHeader(extraConnectOrigins: string[] = []): string {
  const connectSet = new Set<string>(["'self'", ...DEFAULT_CONNECT_ORIGINS]);
  for (const extra of extraConnectOrigins) {
    const normalized = normalizeConnectOrigin(extra);
    if (normalized) connectSet.add(normalized);
  }

  return [
    "default-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'none'",
    "object-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src ${[...connectSet].join(" ")}`,
  ].join("; ");
}

export interface SecurityHeadersOptions {
  extraConnectOrigins?: string[];
  enableHsts?: boolean;
}

export function buildSecurityHeaders(
  options: SecurityHeadersOptions = {}
): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Security-Policy": buildCspHeader(options.extraConnectOrigins ?? []),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy":
      "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
  };

  if (options.enableHsts) {
    headers["Strict-Transport-Security"] =
      "max-age=63072000; includeSubDomains; preload";
  }

  return headers;
}
