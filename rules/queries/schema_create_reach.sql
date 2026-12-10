-- T29 narrow plan build 2 (T29-P1-C589): each non-superuser login role that can CREATE in a schema it doesn't own,
-- itself or through a role it is a member of, with the ACL entry that gives it (the role itself, a group, or public).
-- on_search_path: some login role has the schema on its search_path (its own or the database's setting, else the
-- default, which names schema public and a schema called like the role). Names only.
WITH db AS (
  SELECT d.oid AS db_oid FROM pg_catalog.pg_database d WHERE d.datname = current_catalog
), paths AS (
  SELECT l.rolname AS login_name,
    (SELECT pg_catalog.substr(c.entry, 13)
       FROM pg_catalog.pg_db_role_setting s
       CROSS JOIN LATERAL pg_catalog.unnest(s.setconfig) AS c(entry)
      WHERE c.entry LIKE 'search_path=%'
        AND ((s.setrole = l.oid AND s.setdatabase IN (0, (SELECT db_oid FROM db)))
             OR (s.setrole = 0 AND s.setdatabase = (SELECT db_oid FROM db)))
      ORDER BY (s.setrole <> 0) DESC, (s.setdatabase <> 0) DESC
      LIMIT 1) AS setting
  FROM pg_catalog.pg_roles l
  WHERE l.rolcanlogin
), entries AS (
  SELECT p.login_name, NULL::text AS entry FROM paths p WHERE p.setting IS NULL
  UNION ALL
  SELECT p.login_name, pg_catalog.btrim(e.part, ' ')
  FROM paths p CROSS JOIN LATERAL pg_catalog.unnest(pg_catalog.string_to_array(p.setting, ',')) AS e(part)
  WHERE p.setting IS NOT NULL
), on_path AS (
  SELECT x.login_name,
    CASE WHEN x.entry IS NULL THEN 'public'
         WHEN x.entry ~ '^"[[:punct:]]user"' OR x.entry ~ '^[[:punct:]]user' THEN x.login_name
         WHEN x.entry LIKE '"%' THEN pg_catalog.btrim(x.entry, '"')
         ELSE pg_catalog.lower(x.entry) END AS schema_name
  FROM entries x
  UNION ALL
  SELECT x.login_name, x.login_name FROM entries x WHERE x.entry IS NULL
)
SELECT n.nspname::text AS schema_name, r.rolname::text AS role_name,
  CASE WHEN a.grantee = 0 THEN 'public' ELSE g.rolname::text END AS through,
  EXISTS (SELECT 1 FROM on_path o WHERE o.schema_name = n.nspname) AS on_search_path
FROM pg_catalog.pg_namespace n
CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) AS a
LEFT JOIN pg_catalog.pg_roles g ON g.oid = a.grantee
JOIN pg_catalog.pg_roles r ON r.rolcanlogin AND NOT r.rolsuper AND r.rolname !~ '^pg_'
  AND CASE WHEN a.grantee = 0 OR a.grantee = r.oid THEN true ELSE pg_catalog.pg_has_role(r.oid, a.grantee, 'MEMBER') END
WHERE a.privilege_type = 'CREATE' AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND n.nspname !~ '^pg_(toast_)?temp_'
  AND NOT pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER')
GROUP BY n.nspname, r.rolname, a.grantee, g.rolname
ORDER BY 1, 2, 3
