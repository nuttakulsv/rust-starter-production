-- Run as the schema owner after identity has applied migrations, in the
-- application database. Provision starter_api's password separately (or use
-- workload authentication), and set DATABASE_USERNAME=starter_api for api.
-- Keep the migration/identity owner credential separate from this role.
-- Identity's private listener must only accept authenticated API workloads,
-- for example via a deployment proxy terminating workload mTLS.
CREATE ROLE starter_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO starter_api;
GRANT SELECT (id, email, name, role, created_at, token_version) ON public.users TO starter_api;
GRANT UPDATE (name, updated_at) ON public.users TO starter_api;
-- Fresh application tables have no PUBLIC grants. Do not grant starter_api
-- table-wide privileges, refresh_tokens access, password_hash access or DDL.
