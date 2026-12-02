import type { RenderInput, RenderManifest } from "./render-manifest";

interface RenderSummary {
  id: string;
  name: string;
  frameStart: number;
  frameEnd: number;
  createdAt: string;
}

interface StoredRender extends RenderSummary {
  manifest: string;
}

const summaryColumns =
  "id, name, frame_start AS frameStart, frame_end AS frameEnd, created_at AS createdAt";

export async function createRender(db: D1Database, ownerId: string, input: RenderInput) {
  const { name, frameStart, frameEnd, manifest } = input;
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();

  await db
    .prepare(
      "INSERT INTO render (id, owner_id, name, frame_start, frame_end, manifest, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id, ownerId, name, frameStart, frameEnd, JSON.stringify(manifest), createdAt)
    .run();

  return { id, name, frameStart, frameEnd, createdAt, manifest };
}

export async function getRender(db: D1Database, ownerId: string, id: string) {
  const row = await db
    .prepare(`SELECT ${summaryColumns}, manifest FROM render WHERE id = ? AND owner_id = ?`)
    .bind(id, ownerId)
    .first<StoredRender>();

  return row && { ...row, manifest: JSON.parse(row.manifest) as RenderManifest };
}

export async function listRenders(db: D1Database, ownerId: string, before: string | null) {
  const pageSize = 50;
  let query = db
    .prepare(
      `SELECT ${summaryColumns} FROM render WHERE owner_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`,
    )
    .bind(ownerId, pageSize + 1);

  if (before) {
    const anchor = await db
      .prepare("SELECT created_at FROM render WHERE id = ? AND owner_id = ?")
      .bind(before, ownerId)
      .first<string>("created_at");
    if (anchor === null) return null;

    query = db
      .prepare(
        `SELECT ${summaryColumns} FROM render WHERE owner_id = ? AND (created_at, id) < (?, ?) ORDER BY created_at DESC, id DESC LIMIT ?`,
      )
      .bind(ownerId, anchor, before, pageSize + 1);
  }

  const { results } = await query.all<RenderSummary>();
  const renders = results.slice(0, pageSize);
  return { renders, nextCursor: results.length > pageSize ? renders[pageSize - 1].id : null };
}
