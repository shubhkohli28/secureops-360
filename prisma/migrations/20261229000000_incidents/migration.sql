CREATE TABLE "incidents" (
  "id" TEXT PRIMARY KEY,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "evidence" JSONB NOT NULL,
  "version" INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX "incidents_createdAt_idx" ON "incidents" ("createdAt");
CREATE TABLE "incident_reviews" (
  "id" SERIAL PRIMARY KEY,
  "incidentId" TEXT NOT NULL REFERENCES "incidents" ("id") ON UPDATE CASCADE ON DELETE RESTRICT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "analyst" TEXT NOT NULL,
  "owner" TEXT NOT NULL,
  "verdict" TEXT NOT NULL,
  "notes" TEXT NOT NULL
);
CREATE INDEX "incident_reviews_incidentId_id_idx" ON "incident_reviews" ("incidentId","id");
