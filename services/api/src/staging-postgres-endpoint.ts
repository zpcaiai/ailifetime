// Neon identifies direct and pooled connections to a compute by the same
// endpoint ID. The pooler suffix belongs to the first DNS label only.
export function canonicalPostgresEndpointHost(hostname: string): string {
  const normalized = decodeURIComponent(hostname).toLowerCase().replace(/\.$/, "");
  if (!normalized.endsWith(".neon.tech")) return normalized;
  return normalized.replace(/^(ep-[a-z0-9-]+)-pooler(?=\.)/, "$1");
}
