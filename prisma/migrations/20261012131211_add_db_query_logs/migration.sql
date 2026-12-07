-- CreateTable
CREATE TABLE "db_query_logs" (
    "id" SERIAL NOT NULL,
    "query" TEXT NOT NULL,
    "username" TEXT,
    "risk" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "db_query_logs_pkey" PRIMARY KEY ("id")
);
