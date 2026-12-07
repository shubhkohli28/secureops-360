-- CreateTable
CREATE TABLE "email_scans" (
    "id" SERIAL NOT NULL,
    "sender" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "body" TEXT NOT NULL,
    "phishingScore" INTEGER NOT NULL,
    "risk" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "email_scans_pkey" PRIMARY KEY ("id")
);
