// The calls that are not the stream. Every failure comes back as an Error whose
// message can be shown to a person as it stands.

export const TIMEOUT_MS = 15_000; // building a replay from a large log takes a while

export function createApi(deps = {}) {
  const {
    fetch = (...args) => globalThis.fetch(...args),
    toLogin = () => globalThis.location.assign('/login'),
    timeout = TIMEOUT_MS,
  } = deps;

  async function call(path, body) {
    let response, data = null;
    try {
      response = await fetch(path, {
        method: body ? 'POST' : 'GET',
        headers: body ? { 'Content-Type': 'application/json' } : {},
        body: body && JSON.stringify(body),
        signal: AbortSignal.timeout(timeout),
      });
      if (response.status === 401 || (response.redirected && new URL(response.url).pathname === '/login')) {
        toLogin();
        throw new Error('Your session has ended. Opening the sign-in page.');
      }
      data = await response.json().catch((error) => {
        if (error.name === 'TimeoutError') throw error;
        return null;
      });
    } catch (error) {
      if (response?.status === 401 || response?.redirected) throw error;
      throw new Error(error.name === 'TimeoutError'
        ? 'talos web did not answer in time. It may still apply the change.'
        : 'Cannot reach talos web. Check that it is running.');
    }
    if (!response.ok) {
      throw new Error(typeof data?.error === 'string' && data.error
        ? data.error : `talos web refused the request (HTTP ${response.status}).`);
    }
    if (!data || typeof data !== 'object') throw new Error('talos web sent a reply this page cannot read.');
    return data;
  }

  return {
    scenarios: () => call('/api/scenarios'),
    play: (spec) => call('/api/play', spec),
    reset: () => call('/api/reset', {}),
  };
}
