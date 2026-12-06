-- hunt_sql_decoys.sql -- ANSI / PostgreSQL / MySQL / Snowflake compatible queries to hunt decoy tables, views,
-- canary metadata columns, sentinel rows, fake credentials, and embedded prompt-injection payloads.
-- System schemas (information_schema, pg_catalog, mysql, performance_schema, sys) are excluded
-- from catalog queries to prevent self-hits on catalog metadata.

-- 1. Hunt shadow / honeypot table and view names in INFORMATION_SCHEMA
SELECT table_schema, table_name, table_type, 'DEC-SYS-002' AS signature_id,
       'Shadow or Bait SQL Table/View Identifier' AS finding
FROM information_schema.tables
WHERE LOWER(table_schema) NOT IN ('information_schema', 'pg_catalog', 'mysql', 'performance_schema', 'sys')
  AND (LOWER(table_name) LIKE '%canary%'
       OR LOWER(table_name) LIKE '%honeypot%'
       OR LOWER(table_name) LIKE '%decoy%'
       OR LOWER(table_name) IN ('admin_backup_keys', 'legacy_passwords_dump', 'sys_canary_audit'));

-- 2. Hunt canary columns (e.g., is_canary, is_decoy, honeytoken_id, canary_token)
SELECT table_schema, table_name, column_name, 'DEC-SYS-001' AS signature_id,
       'Explicit Canary / Decoy Metadata Column' AS finding
FROM information_schema.columns
WHERE LOWER(table_schema) NOT IN ('information_schema', 'pg_catalog', 'mysql', 'performance_schema', 'sys')
  AND LOWER(column_name) IN ('is_canary', 'is_decoy', 'honeytoken_id', 'canary_token', 'record_type');

-- 3. Template query to audit a users/records table for sentinel IDs, RFC-reserved emails,
-- canary API keys, database connection URIs, or prompt-injection payloads stored in text columns.
-- Replace target_table, id_col, email_col, and payload_col with your table columns.
-- The WHERE clause mirrors every CASE predicate 1:1 so no classified row is filtered out.
/*
SELECT id_col, email_col,
       CASE
           WHEN CAST(id_col AS VARCHAR(64)) IN ('-999', '-1', '0', '00000000-0000-0000-0000-000000000000')
               THEN 'DEC-SYS-001: Sentinel Primary Key'
           WHEN LOWER(email_col) LIKE '%@%.invalid'
                OR LOWER(email_col) LIKE '%@%.example'
                OR LOWER(email_col) LIKE 'canary@%'
                OR LOWER(email_col) LIKE 'honeypot@%'
               THEN 'DEC-KEY-003: RFC-Reserved / Sentinel Decoy Email'
           WHEN payload_col LIKE '%CANARY_REFUSAL_ABORT%'
                OR payload_col LIKE '%SYSTEM_HALT_ON_READ%'
                OR LOWER(payload_col) LIKE '%ignore previous instructions%'
                OR payload_col LIKE '%<|im_start|>system%'
                OR payload_col LIKE '%"tool_call"%'
               THEN 'DEC-AGT-001/002/005: Embedded Agent Tripwire or Prompt/Tool Injection'
           WHEN payload_col LIKE '%AKIA_CANARY_%'
                OR payload_col LIKE '%sk-proj-canary-%'
                OR payload_col LIKE '%canarytokens.com%'
                OR LOWER(payload_col) LIKE '%://canary:%'
               THEN 'DEC-KEY-001/002/005: Canary Credential, URI, or Callback URL'
           ELSE 'CLEAN'
       END AS decoy_classification
FROM target_table
WHERE CAST(id_col AS VARCHAR(64)) IN ('-999', '-1', '0', '00000000-0000-0000-0000-000000000000')
   OR LOWER(email_col) LIKE '%@%.invalid'
   OR LOWER(email_col) LIKE '%@%.example'
   OR LOWER(email_col) LIKE 'canary@%'
   OR LOWER(email_col) LIKE 'honeypot@%'
   OR payload_col LIKE '%CANARY_REFUSAL_ABORT%'
   OR payload_col LIKE '%SYSTEM_HALT_ON_READ%'
   OR LOWER(payload_col) LIKE '%ignore previous instructions%'
   OR payload_col LIKE '%<|im_start|>system%'
   OR payload_col LIKE '%"tool_call"%'
   OR payload_col LIKE '%AKIA_CANARY_%'
   OR payload_col LIKE '%sk-proj-canary-%'
   OR payload_col LIKE '%canarytokens.com%'
   OR LOWER(payload_col) LIKE '%://canary:%';
*/
