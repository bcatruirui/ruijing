// Retry only transient failures of fixed public dataset requests. No visitor data.
const transientStatuses = new Set([408, 429, 500, 502, 503, 504]);
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

export async function fetchWithRetry(request, { attempts = 3, sleep = pause, maxDelayMs = 5000 } = {}) {
  for (let attempt = 1; ; attempt++) {
    let response;
    try {
      response = await request();
    } catch (error) {
      if (attempt >= attempts) throw error;
      await sleep(Math.min(500 * 2 ** (attempt - 1), maxDelayMs));
      continue;
    }
    if (!transientStatuses.has(response.status) || attempt >= attempts) return response;
    const retryAfter = response.headers.get("retry-after");
    let delay = Math.min(500 * 2 ** (attempt - 1), maxDelayMs);
    if (retryAfter !== null) {
      const seconds = /^\d+$/.test(retryAfter) ? Number(retryAfter) * 1000 : Date.parse(retryAfter) - Date.now();
      if (Number.isFinite(seconds)) {
        // Do not hammer a server which requests a longer wait than this check allows.
        if (seconds > maxDelayMs) return response;
        delay = Math.max(delay, seconds);
      }
    }
    await response.body?.cancel().catch(() => {});
    await sleep(delay);
  }
}

export async function probePublicSource(id, url, { fetchImpl = fetch, sleep = pause } = {}) {
  let requests = 0;
  const request = (method, headers) => fetchWithRetry(() => {
    requests++;
    return fetchImpl(url, { method, headers, redirect: "follow", signal: AbortSignal.timeout(6000) });
  }, { sleep });
  try {
    let response = await request("HEAD");
    if ([403, 405, 501].includes(response.status)) {
      await response.body?.cancel().catch(() => {});
      response = await request("GET", { Range: "bytes=0-1023" });
      await response.body?.cancel().catch(() => {});
    }
    return {
      id, url, checkedAt: new Date().toISOString(), ok: response.ok,
      status: response.status, requests,
      lastModified: response.headers.get("last-modified"),
      contentLength: response.headers.get("content-length"),
    };
  } catch (error) {
    return { id, url, checkedAt: new Date().toISOString(), ok: false, requests, error: String(error.message).slice(0, 120) };
  }
}
