// Worker-side entry points for authentication. All state lives in the
// VaultDO singleton; this module only routes requests to it. Responses
// (including Set-Cookie) are passed through untouched.

import type { Env } from '../shared/protocol.ts';

function vaultStub(env: Env): DurableObjectStub {
  return env.VAULT.get(env.VAULT.idFromName('vault'));
}

/** Paths owned by the auth / setup / vault / settings API. */
export function isAuthPath(pathname: string): boolean {
  return (
    pathname === '/api/vault' ||
    pathname === '/api/settings' ||
    pathname === '/api/auth' ||
    pathname === '/api/setup' ||
    pathname.startsWith('/api/auth/') ||
    pathname.startsWith('/api/setup/') ||
    pathname.startsWith('/api/settings/')
  );
}

/**
 * Handle an auth-path request by forwarding it verbatim to the VaultDO
 * singleton, preserving method, headers (cookie, CF-Connecting-IP, Origin)
 * and body. The DO's response is returned as-is so Set-Cookie survives.
 */
export async function handleAuthRequest(request: Request, env: Env): Promise<Response> {
  return vaultStub(env).fetch(request);
}

/**
 * Check the session cookie on a request (used by the worker to gate the
 * SSH/SFTP APIs). The cookie is forwarded to the DO, which hashes the token
 * and looks it up; nothing about the session is trusted client-side.
 */
export async function requireAuth(request: Request, env: Env): Promise<boolean> {
  const cookie = request.headers.get('Cookie');
  if (!cookie) return false;
  try {
    const response = await vaultStub(env).fetch(
      new Request('https://vault.internal/internal/verify-session', {
        method: 'GET',
        headers: {
          Cookie: cookie,
          'X-WebSSH-Internal': '1',
        },
      }),
    );
    return response.ok;
  } catch {
    return false;
  }
}
