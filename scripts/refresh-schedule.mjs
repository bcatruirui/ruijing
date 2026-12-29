const HOUR = 3600000;

// A successful build can still contain an unavailable or stale optional source.
// Retrying a source does not make its publication or observation dates newer.
export function dueSources(cadence, previous, state, now, full = false) {
  return Object.entries(cadence).filter(([id, hours]) => {
    const last = state[id];
    const source = previous?.sources?.find(item => item.id === id);
    if (full || !source || !Number.isFinite(last) || last > now) return true;
    const expires = Date.parse(source.expiresAt);
    if (source.state === "unavailable" || !Number.isFinite(expires))
      hours = Math.min(hours, 2);
    else if (source.state === "stale" || expires <= now) {
      if (last < expires && expires <= now) return true;
      hours = Math.min(hours, 6);
    }
    return now - last >= hours * HOUR;
  }).map(([id]) => id);
}

// Match build-data's dependency expansion so the same source isn't immediately re-run.
export function expandRefreshDependencies(ids) {
  const due = new Set(ids);
  if (["iptoasn-v4", "iptoasn-v6", "ffraud"].some(id => due.has(id))) due.add("ffraud-asn");
  if (due.has("dbip-asn")) due.add("ipverse-network");
  return [...due];
}
