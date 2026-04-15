-- AlterTable
ALTER TABLE "projects" ADD COLUMN "deployment_mode" TEXT NOT NULL DEFAULT 'pentest';
ALTER TABLE "projects" ADD COLUMN "scope_extra_hosts" TEXT[] DEFAULT ARRAY[]::TEXT[];
ALTER TABLE "projects" ADD COLUMN "rate_limit_global_rps" INTEGER NOT NULL DEFAULT 30;
ALTER TABLE "projects" ADD COLUMN "rate_limit_per_host_cooldown_ms" INTEGER NOT NULL DEFAULT 500;
