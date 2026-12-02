import { z } from "zod";

const packagePath = z
  .string()
  .min(1)
  .max(512)
  .refine(
    (path) =>
      !/[\\:\p{Cc}]/u.test(path) &&
      path.split("/").every((part) => part !== "" && part !== "." && part !== ".."),
    "Use a relative, slash-separated package path.",
  );

const packagePaths = z.array(z.unknown()).max(2000).pipe(z.array(packagePath));

export const manifestSchema = z.strictObject({
  scenePath: packagePath,
  mayaVersion: z.string().trim().min(1).max(32),
  mtoaVersion: z.string().trim().min(1).max(32),
  renderDevice: z.enum(["cpu", "gpu"]),
  requiredAssets: packagePaths,
  packagedFiles: packagePaths,
});

export const renderInput = z
  .strictObject({
    name: z.string().trim().min(1).max(120),
    frameStart: z.int32(),
    frameEnd: z.int32(),
    manifest: manifestSchema,
  })
  .refine(({ frameStart, frameEnd }) => frameStart <= frameEnd, {
    path: ["frameEnd"],
    message: "The last frame must be at or after the first frame.",
  });

export type RenderInput = z.infer<typeof renderInput>;
type RenderManifest = z.infer<typeof manifestSchema>;

export function preflightManifest(manifest: RenderManifest) {
  const issues: { field: keyof RenderManifest; message: string; path?: string }[] = [];
  if (!/\.m[ab]$/i.test(manifest.scenePath)) {
    issues.push({ field: "scenePath", message: "Choose a Maya .ma or .mb scene." });
  }
  if (!/^2027(?:[.\s]|$)/.test(manifest.mayaVersion)) {
    issues.push({
      field: "mayaVersion",
      message: "The first Deadline Cloud pilot targets Maya 2027.",
    });
  }
  if (manifest.renderDevice !== "cpu") {
    issues.push({
      field: "renderDevice",
      message: "The first Deadline Cloud pilot uses Arnold CPU.",
    });
  }

  const packaged = new Set(manifest.packagedFiles);
  if (!packaged.has(manifest.scenePath)) {
    issues.push({
      field: "scenePath",
      path: manifest.scenePath,
      message: "The scene is missing from the package manifest.",
    });
  }
  for (const path of new Set(manifest.requiredAssets)) {
    if (!packaged.has(path)) {
      issues.push({
        field: "requiredAssets",
        path,
        message: "A required asset is missing from the package manifest.",
      });
    }
  }

  return { valid: issues.length === 0, issues };
}
