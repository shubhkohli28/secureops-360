import { execFileSync } from "node:child_process";

// Use a direct connection for Prisma's advisory lock. Keep the pooled runtime URL intact.
export function migrationUrl(env) {
  if (env.VERCEL_ENV !== "production") return null;
  if (!env.DATABASE_URL) throw new Error("Production requires DATABASE_URL.");
  let url;
  try {
    url = new URL(env.DATABASE_URL);
  } catch {
    throw new Error("DATABASE_URL is invalid.");
  }
  if (/^ep-[a-z0-9-]+-pooler\..+\.neon\.tech$/i.test(url.hostname)) {
    url.hostname = url.hostname.replace(/-pooler\./i, ".");
  }
  return url.href;
}

if (import.meta.main) {
  const direct = migrationUrl(process.env);
  if (direct) {
    execFileSync("npm", ["run", "db:deploy"], {
      env: { ...process.env, DATABASE_URL: direct },
      stdio: "inherit",
    });
  }
}
