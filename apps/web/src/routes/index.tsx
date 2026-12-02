import { createFileRoute } from "@tanstack/react-router";

export const Route = createFileRoute("/")({ component: Home });

function Home() {
  return (
    <main className="mx-auto flex min-h-svh max-w-3xl flex-col justify-center px-6 py-16 sm:px-12">
      <p className="mb-5 text-sm font-medium text-neutral-500 dark:text-neutral-400">Bisel</p>
      <h1 className="text-4xl font-semibold tracking-tight text-balance sm:text-6xl">
        Hosted 3D Rendering
      </h1>
      <p className="mt-5 max-w-md text-base leading-relaxed text-neutral-600 sm:text-lg dark:text-neutral-300">
        Bisel is in development. It aims to help artists submit scene revisions, preview frames, and
        track renders in one place.
      </p>
    </main>
  );
}
