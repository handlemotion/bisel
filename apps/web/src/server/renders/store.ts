import { manifestSchema, type RenderInput } from "./manifest";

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
const detailColumns = `${summaryColumns}, manifest`;
const insertDraft = `INSERT INTO render (id, owner_id, name, frame_start, frame_end, manifest, created_at, request_key)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (owner_id, request_key) DO NOTHING`;
const pageSize = 50;

function summarizeDraft(summary: RenderSummary) {
  return { ...summary, status: "draft" as const };
}

function readDraft({ manifest, ...summary }: StoredRender) {
  return { ...summarizeDraft(summary), manifest: manifestSchema.parse(JSON.parse(manifest)) };
}

export async function checkRenderReadiness(db: D1Database) {
  await db.batch([
    db.prepare(`SELECT ${detailColumns} FROM render LIMIT 0`),
    db.prepare(`EXPLAIN ${insertDraft}`).bind(null, null, null, null, null, null, null, null),
  ]);
}

export function renderStore(db: D1Database, ownerId: string) {
  return {
    async create(input: RenderInput, requestKey: string | null) {
      const { name, frameStart, frameEnd, manifest } = input;
      const id = crypto.randomUUID();
      const createdAt = new Date().toISOString();
      const serialized = JSON.stringify(manifest);
      const insert = db
        .prepare(insertDraft)
        .bind(id, ownerId, name, frameStart, frameEnd, serialized, createdAt, requestKey);

      if (requestKey === null) {
        await insert.run();
        return { ...summarizeDraft({ id, name, frameStart, frameEnd, createdAt }), manifest };
      }

      const [, { results }] = await db.batch<StoredRender>([
        insert,
        db
          .prepare(`SELECT ${detailColumns} FROM render WHERE owner_id = ? AND request_key = ?`)
          .bind(ownerId, requestKey),
      ]);
      const row = results[0];
      if (!row) throw new Error("Render draft write returned no row.");

      if (
        row.name !== name ||
        row.frameStart !== frameStart ||
        row.frameEnd !== frameEnd ||
        row.manifest !== serialized
      ) {
        return null;
      }

      return readDraft(row);
    },

    async get(id: string) {
      const row = await db
        .prepare(`SELECT ${detailColumns} FROM render WHERE owner_id = ? AND id = ?`)
        .bind(ownerId, id)
        .first<StoredRender>();

      return row && readDraft(row);
    },

    async list(before: string | null) {
      const limit = pageSize + 1;
      const select = `SELECT ${summaryColumns} FROM render WHERE owner_id = ?`;
      const order = "ORDER BY created_at DESC, id DESC LIMIT ?";
      let query = db.prepare(`${select} ${order}`).bind(ownerId, limit);

      if (before !== null) {
        const anchor = await db
          .prepare("SELECT created_at FROM render WHERE owner_id = ? AND id = ?")
          .bind(ownerId, before)
          .first<string>("created_at");
        if (anchor === null) return null;

        query = db
          .prepare(`${select} AND (created_at, id) < (?, ?) ${order}`)
          .bind(ownerId, anchor, before, limit);
      }

      const { results } = await query.all<RenderSummary>();
      return {
        renders: results.slice(0, pageSize).map(summarizeDraft),
        nextCursor: results.length > pageSize ? results[pageSize - 1].id : null,
      };
    },
  };
}

export type RenderStore = ReturnType<typeof renderStore>;
