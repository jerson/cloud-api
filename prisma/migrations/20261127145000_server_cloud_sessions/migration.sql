-- Existing account, identity and device rows are unchanged. Previously issued
-- client-profile cookies deliberately require a fresh sign-in.
CREATE TABLE "CloudSession" (
  "id" VARCHAR(64) NOT NULL,
  "userId" BIGINT NOT NULL,
  "provider" TEXT NOT NULL,
  "providerUserId" TEXT NOT NULL,
  "oidcProviderKey" TEXT,
  "oidcClientId" TEXT,
  "providerToken" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "revokedAt" TIMESTAMP(3),
  CONSTRAINT "CloudSession_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "CloudSession_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "CloudSession_userId_idx" ON "CloudSession"("userId");
CREATE INDEX "CloudSession_expiresAt_idx" ON "CloudSession"("expiresAt");
