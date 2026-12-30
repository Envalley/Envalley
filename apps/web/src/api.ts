export interface HubStatus {
  storeId: string;
  runId: string;
}

function isId(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
}

export async function getStatus(signal: AbortSignal): Promise<HubStatus> {
  const response = await fetch('/api/status', {
    signal,
    cache: 'no-store',
    headers: { Accept: 'application/json' },
  });
  const type = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase();
  if (response.status !== 200 || type !== 'application/json') {
    throw new Error('Unexpected Hub response');
  }
  const data: unknown = await response.json();
  if (
    !data ||
    typeof data !== 'object' ||
    !('storeId' in data) ||
    !('runId' in data) ||
    !isId(data.storeId) ||
    !isId(data.runId)
  ) {
    throw new Error('Invalid Hub status');
  }
  return { storeId: data.storeId, runId: data.runId };
}
