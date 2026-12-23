/* The practice ids Custosa has: the names of core's app/knowledge/practices files. A record id or a ref is
 * practice@place, which reads like an email address, so the tool trusts the part before the @ only when it is one of
 * these (tool.mjs placePart). test/t29-findings-request.test.mjs fails when the list and core's differ. */
export const PRACTICE_IDS = Object.freeze(new Set([
  "access-audit-log", "ai-agent-tools-least-privilege", "ai-log-encryption", "ai-log-retention",
  "ai-provider-retention", "ai-trace-redaction", "api-rate-limited", "app-password-policy",
  "app-role-least-privilege", "audit-actor-recorded", "audit-log-append-only", "audit-log-reviewed",
  "audit-patient-recorded", "auth-login-throttling", "auth-on-by-default", "auth-session-revocation",
  "auth-users-not-exposed", "authz-every-handler", "break-glass-access", "client-storage-no-phi",
  "clinical-record-integrity", "column-encryption-highly-sensitive", "constraints-no-hidden-value-probe",
  "data-inventory", "db-connection-logging", "db-logs-exported", "db-network-restrictions", "db-storage-encrypted",
  "db-tls-enforced", "debug-off-cors-scoped", "definer-functions-locked", "dependency-scanning-ci",
  "edge-function-auth", "elevated-routes-check-ownership", "embedding-text-copies", "encryption-key-rotation",
  "error-tracking-no-phi", "exports-deidentified", "firestore-pitr-backups", "firestore-rules-owner-scoped",
  "framework-auth-bypass-versions", "hsts-enabled", "inbound-webhooks-verified", "least-grants-on-patient-tables",
  "minimal-columns-to-client", "mobile-keychain-storage", "mobile-screen-privacy", "no-committed-secrets",
  "no-device-linkage-in-events", "no-phi-in-ai-metadata", "no-phi-in-app-logs", "no-phi-in-db-logs", "no-phi-in-urls",
  "no-server-secrets-in-client", "no-trackers-on-signed-in", "notification-content-minimal", "oauth-pkce-flow",
  "object-storage-private", "password-encoder-slow-hash", "patient-record-export", "pgaudit-no-literals",
  "phi-only-in-covered-platform-services", "phi-responses-not-cached", "platform-accounts-mfa",
  "platform-auth-settings", "platform-high-compliance", "platform-pitr", "prompt-minimization",
  "public-schema-create-revoked", "purge-deleted-rows", "rag-retrieval-scoped", "realtime-channels-authorized",
  "repo-no-data-dumps", "rls-enabled", "rls-forced", "rls-policies-no-user-editable-claims", "rls-policies-scoped",
  "secrets-hashed-or-encrypted", "security-events-logged", "session-cookie-flags", "session-timeouts",
  "signed-urls-short-lived", "signup-role-server-set", "sql-parameterized-fetch-allowlisted", "staff-mfa-enforced",
  "storage-buckets-private", "synthetic-dev-data", "tenant-key-on-patient-tables", "upload-validation",
  "vendor-flows-minimized", "views-respect-rls", "write-fields-allowlisted",
]));
