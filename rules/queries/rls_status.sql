SELECT n.nspname::text AS schema_name, c.relname::text AS table_name, c.relrowsecurity AS rls_enabled,
       c.relforcerowsecurity AS rls_forced
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') AND n.nspname !~ '^pg_'
   AND NOT (n.nspname IN ('auth', 'storage', 'extensions', 'graphql', 'graphql_public', 'realtime', '_realtime', 'vault', 'pgsodium', 'pgsodium_masks', 'supabase_functions', 'supabase_migrations', 'net', 'cron', 'pgbouncer', '_analytics', 'pgmq')
            AND EXISTS (SELECT 1 FROM pg_roles s WHERE s.rolname = 'supabase_auth_admin')
            AND EXISTS (SELECT 1 FROM pg_roles s WHERE s.rolname = 'supabase_storage_admin'))
 ORDER BY 1, 2
