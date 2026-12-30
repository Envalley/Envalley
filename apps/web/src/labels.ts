// Compare complete labels as read aloud, including the scope of each action.
const accessibleName = (text: string) =>
  text
    .replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]+/gu, '')
    .normalize('NFC')
    .replace(/\p{White_Space}+/gu, ' ')
    .trim();

const hasBidi = (text: string) => /\p{Bidi_Control}/u.test(text);

export function visibleName(raw: string, id: string) {
  if (accessibleName(raw) === '') {
    return id;
  }
  return hasBidi(raw) ? raw + ' · ' + id : raw;
}

export function distinctLabels<T extends { id: string }>(
  items: T[],
  describe: (item: T) => string,
  identify: (item: T) => string = (item) => item.id,
  rawName?: (item: T) => string,
) {
  const rows = items.map((item) => ({ item, label: describe(item), duplicate: false }));
  const names = new Map<string, (typeof rows)[number]>();
  for (const row of rows) {
    const key = accessibleName(row.label);
    const raw = rawName?.(row.item);
    if (
      key === '' ||
      hasBidi(row.label) ||
      (raw !== undefined && (accessibleName(raw) === '' || hasBidi(raw)))
    ) {
      row.duplicate = true;
    }
    const previous = names.get(key);
    if (previous) {
      previous.duplicate = true;
      row.duplicate = true;
    }
    names.set(key, row);
  }

  // Distinct IDs give distinct suffixes, but a user can name a third item
  // after a suffixed label. Follow those collisions, visiting each row once.
  const collisions = rows.filter((row) => row.duplicate);
  for (const row of collisions) {
    row.label += ' · ' + identify(row.item);
    const other = names.get(accessibleName(row.label));
    if (other && !other.duplicate) {
      other.duplicate = true;
      collisions.push(other);
    }
  }
  return rows;
}
