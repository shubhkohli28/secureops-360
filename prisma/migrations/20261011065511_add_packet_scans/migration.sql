-- CreateTable
CREATE TABLE "packet_scans" (
    "id" SERIAL NOT NULL,
    "fileName" TEXT NOT NULL,
    "totalPackets" INTEGER NOT NULL,
    "uniqueSourceIps" INTEGER NOT NULL,
    "uniqueDestinationIps" INTEGER NOT NULL,
    "topProtocol" TEXT,
    "suspicious" BOOLEAN NOT NULL DEFAULT false,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "packet_scans_pkey" PRIMARY KEY ("id")
);
