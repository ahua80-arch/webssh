import type { Env } from './shared/protocol';
import { VaultDO } from './backend/vault-do';
import { SSHSessionDO } from './backend/session-do';
import { handleAuthRequest, isAuthPath, requireAuth } from './auth/guard';

export { VaultDO, SSHSessionDO };

const SECURITY_HEADERS: Record<string, string> = {
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self' data:",
    "connect-src 'self' ws: wss:",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join('; '),
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

function withSecurityHeaders(response: Response): Response {
  if (response.status === 101) return response; // WebSocket upgrade, headers immutable
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function jsonError(message: string, status: number): Response {
  return Response.json({ error: message }, { status, headers: { 'Cache-Control': 'no-store' } });
}

function isLocalDev(url: URL): boolean {
  return url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
}

function originOk(request: Request, url: URL): boolean {
  const origin = request.headers.get('Origin');
  if (origin === null) return request.method === 'GET';
  return origin === url.origin;
}

async function createSshSession(env: Env): Promise<Response> {
  const id = env.SSH_SESSIONS.newUniqueId();
  const stub = env.SSH_SESSIONS.get(id);
  const res = await stub.fetch(new Request('https://session.internal/ticket', { method: 'POST' }));
  if (!res.ok) return jsonError('Unable to create session', 503);
  const { ticket, expiresAt } = await res.json<{ ticket: string; expiresAt: number }>();
  return Response.json(
    { sessionId: id.toString(), ticket, expiresAt },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}

async function forwardWs(request: Request, env: Env, internalPath: string): Promise<Response> {
  const url = new URL(request.url);
  const sessionId = url.searchParams.get('session') ?? '';
  let id: DurableObjectId;
  try { id = env.SSH_SESSIONS.idFromString(sessionId); } catch { return jsonError('Invalid session', 401); }
  const internal = new URL(`https://session.internal${internalPath}`);
  for (const key of ['ticket', 'token']) {
    const value = url.searchParams.get(key);
    if (value) internal.searchParams.set(key, value);
  }
  const headers = new Headers();
  headers.set('Upgrade', 'websocket');
  return env.SSH_SESSIONS.get(id).fetch(new Request(internal, { headers }));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (url.protocol === 'http:' && !isLocalDev(url)) {
        if (url.pathname.startsWith('/api/')) return withSecurityHeaders(jsonError('HTTPS required', 403));
        url.protocol = 'https:';
        return Response.redirect(url.toString(), 301);
      }

      if (url.pathname.startsWith('/api/')) {
        if (!originOk(request, url)) return withSecurityHeaders(jsonError('Origin not allowed', 403));

        if (isAuthPath(url.pathname)) {
          return withSecurityHeaders(await handleAuthRequest(request, env));
        }

        if (url.pathname === '/api/ssh/session' && request.method === 'POST') {
          if (!(await requireAuth(request, env))) return withSecurityHeaders(jsonError('Unauthorized', 401));
          return withSecurityHeaders(await createSshSession(env));
        }
        if (url.pathname === '/api/ssh/ws' && request.method === 'GET') {
          if (!(await requireAuth(request, env))) return jsonError('Unauthorized', 401);
          return forwardWs(request, env, '/connect');
        }
        if (url.pathname === '/api/sftp/ws' && request.method === 'GET') {
          if (!(await requireAuth(request, env))) return jsonError('Unauthorized', 401);
          return forwardWs(request, env, '/sftp');
        }
        return withSecurityHeaders(jsonError('Not found', 404));
      }

      if (!env.ASSETS) return withSecurityHeaders(jsonError('Assets not configured', 503));
      const assetResponse = await env.ASSETS.fetch(request);
      return withSecurityHeaders(assetResponse);
    } catch (err) {
      console.error('worker error', err instanceof Error ? err.message : String(err));
      return withSecurityHeaders(jsonError('Internal server error', 500));
    }
  },
};
