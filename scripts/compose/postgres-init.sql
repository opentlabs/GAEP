-- Roles for the reference Docker Compose deployment. The passwords are local
-- demo values; replace them outside local demos.
--
-- The image's bootstrap superuser is "postgres". GAEP's two execution roles
-- are ordinary roles: the lockdown guards allowlist gaep_proxy, which runs
-- only approved destructive statements, and refuse gaep_writer, which runs
-- every other statement.
CREATE ROLE gaep_proxy LOGIN PASSWORD 'gaep_proxy_password';
CREATE ROLE gaep_writer LOGIN PASSWORD 'gaep_writer_password';
GRANT CONNECT ON DATABASE app TO gaep_proxy, gaep_writer;
GRANT USAGE ON SCHEMA public TO gaep_proxy, gaep_writer;
