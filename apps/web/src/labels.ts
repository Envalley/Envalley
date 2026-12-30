// Accessible names collapse runs of spaces, and a name can contain the
// separator between a token and its space. Compare the complete labels.
export function distinctLabels<T extends { id: string }>(
  items: T[],
  describe: (item: T) => string,
  identify: (item: T) => string = (item) => item.id,
) {
  const counts = new Map<string, number>();
  const rows = items.map((item) => {
    const text = describe(item);
    const key = text.replace(/ {2,}/g, ' ');
    counts.set(key, (counts.get(key) ?? 0) + 1);
    return { item, text, key };
  });
  return rows.map(({ item, text, key }) => {
    const duplicate = counts.get(key) !== 1;
    return { item, duplicate, label: duplicate ? text + ' · ' + identify(item) : text };
  });
}
