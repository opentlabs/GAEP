# VHS tape for docs/demo/lockdown.gif
#
# Records the PostgreSQL lockdown demo against a live database. Every line of
# output in the GIF is real psql output, not a mock-up.
#
# Prerequisites (see docs/demo/README.md for the full setup):
#   - PostgreSQL reachable on 127.0.0.1:55433 with database "app"
#   - roles app_actor and gaep_proxy
#   - table public.customers with 4 rows, owned by app_actor
#   - lockdown guards installed via scripts/install_postgres_lockdown.py
#
# Render with:  vhs docs/demo/lockdown.tape

Output docs/demo/lockdown.gif

Set Shell bash
Set FontSize 16
Set Width 1440
Set Height 720
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 18ms

Hide
Type `export PATH=/opt/homebrew/opt/libpq/bin:$PATH`
Enter
Type `export PS1='$ '`
Enter
Type `AGENT='postgresql://app_actor:actor@127.0.0.1:55433/app'`
Enter
Type `PROXY='postgresql://gaep_proxy:proxy@127.0.0.1:55433/app'`
Enter
Type `ADMIN='postgresql://postgres:test@127.0.0.1:55433/app'`
Enter
Type `clear`
Enter
Show

Sleep 1s

Type `# A production table an AI agent has been given access to`
Enter
Type `psql $ADMIN -c 'SELECT * FROM customers ORDER BY id;'`
Enter
Sleep 2s

Type `# The agent's own database role owns the table and holds every privilege on it:`
Enter
Type `psql $ADMIN -tAc "SELECT tableowner FROM pg_tables WHERE tablename='customers'"`
Enter
Sleep 1s
Type `psql $ADMIN -tAc "SELECT string_agg(privilege_type,', ') FROM information_schema.role_table_grants WHERE grantee='app_actor'"`
Enter
Sleep 2s

Type `# The agent panics and drops its own table. No approval.`
Enter
Type `psql $AGENT -v VERBOSITY=terse -c 'DROP TABLE customers;'`
Enter
Sleep 2500ms

Type `# It tries again, this time wiping every row:`
Enter
Type `psql $AGENT -v VERBOSITY=terse -c 'DELETE FROM customers;'`
Enter
Sleep 2500ms

Type `# Even a SUPERUSER using replica mode, the classic way to skip triggers:`
Enter
Type `psql $ADMIN -v VERBOSITY=terse -c "SET session_replication_role='replica'; DROP TABLE customers;"`
Enter
Sleep 2500ms

Type `# Nothing was destroyed. The database itself refused.`
Enter
Type `psql $ADMIN -c 'SELECT count(*) AS rows_remaining FROM customers;'`
Enter
Sleep 2s

Type `# The GAEP proxy role, in a transaction marked as approved, still executes:`
Enter
Type `psql $PROXY -c "BEGIN; SET LOCAL gaep.allow_destructive = 'on'; DELETE FROM customers WHERE name='Globex'; COMMIT;"`
Enter
Sleep 3s
