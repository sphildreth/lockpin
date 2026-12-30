let cachedCSRF = '';

export interface SessionInfo {
  authenticated: boolean;
  csrf_token: string;
  principal?: {
    id: string;
    username: string;
    display_name: string;
    email: string;
    is_system_admin: boolean;
    kind: string;
  };
  amr?: string[];
}

export async function fetchSession(): Promise<SessionInfo> {
  const res = await fetch('/api/v1/session', { credentials: 'same-origin' });
  const data = (await res.json()) as SessionInfo;
  if (data.csrf_token) {
    cachedCSRF = data.csrf_token;
  }
  return data;
}

export async function ensureCSRF(): Promise<string> {
  if (cachedCSRF) return cachedCSRF;
  const s = await fetchSession();
  return s.csrf_token;
}

export class ApiError extends Error {
  status: number;
  code?: string;
  constructor(status: number, message: string, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function apiRequest<T = unknown>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers);
  if (method !== 'GET' && method !== 'HEAD') {
    const token = await ensureCSRF();
    headers.set('X-LockPin-CSRF', token);
    if (!headers.has('Content-Type') && options.body && typeof options.body === 'string') {
      headers.set('Content-Type', 'application/json');
    }
  }
  const res = await fetch(path, {
    ...options,
    method,
    headers,
    credentials: 'same-origin',
  });
  if (res.status === 204) {
    return undefined as T;
  }
  const ct = res.headers.get('content-type') || '';
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    let code: string | undefined;
    if (ct.includes('application/json')) {
      try {
        const body = (await res.json()) as { error?: string; code?: string };
        if (body.error) msg = body.error;
        if (body.code) code = body.code;
      } catch {
        // ignore parse failure
      }
    }
    throw new ApiError(res.status, msg, code);
  }
  if (ct.includes('application/json')) {
    const data = (await res.json()) as T & { csrf_token?: string };
    if (data && typeof data === 'object' && 'csrf_token' in data && data.csrf_token) {
      cachedCSRF = data.csrf_token;
    }
    return data;
  }
  return undefined as T;
}

export function setCachedCSRF(token: string) {
  cachedCSRF = token;
}

// Base64URL helpers for WebAuthn browser ceremonies (zero external dependencies).
export function base64urlToBytes(str: string): ArrayBuffer {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out.buffer;
}

export function bytesToBase64url(buf: ArrayBuffer | null): string {
  if (!buf) return '';
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
