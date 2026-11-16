// The Vercel project's current NEXT_PUBLIC_WORKER_URL points to a different
// Worker with a different domain pool. Keep production on the Worker that
// owns this repo's D1 database and configured email domains.
function resolveWorkerUrl(): string {
  if (process.env.NODE_ENV === "development") {
    return process.env.NEXT_PUBLIC_WORKER_URL?.replace(/\/$/, "") || "http://localhost:8787";
  }
  return "https://temp-mail-worker.tempm-worker.workers.dev";
}

export const WORKER_URL = resolveWorkerUrl();
