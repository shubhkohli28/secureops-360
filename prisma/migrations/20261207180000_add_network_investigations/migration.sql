CREATE TABLE "network_captures" (
    "id" SERIAL NOT NULL,
    "kind" TEXT NOT NULL,
    "label" TEXT NOT NULL,
    "startedAt" TIMESTAMP(3),
    "completedAt" TIMESTAMP(3),
    "packetCount" INTEGER NOT NULL,
    "packets" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "network_captures_pkey" PRIMARY KEY ("id")
);

ALTER TABLE "alerts"
    ADD COLUMN "captureId" INTEGER,
    ADD COLUMN "evidence" JSONB,
    ADD COLUMN "verdict" TEXT,
    ADD COLUMN "notes" TEXT;

CREATE INDEX "alerts_captureId_idx" ON "alerts"("captureId");

ALTER TABLE "alerts" ADD CONSTRAINT "alerts_captureId_fkey"
    FOREIGN KEY ("captureId") REFERENCES "network_captures"("id")
    ON DELETE SET NULL ON UPDATE CASCADE;
