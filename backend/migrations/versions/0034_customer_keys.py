"""The customer becomes part of every natural key on a customer-owned table.

Step 0c part 1 of multi-customer separation. Until now an alert was unique by source and external id, an
integration by its name, an endpoint by source and agent id, and so on: two customers with the same tool would
collide, and with row-level security one of them would get an error about a row it cannot see. Each of those keys
now ends with customer_id. Keys made of generated ids are unique on their own and stay as they are.

customer_id is the last column, not the first, so the index still serves a lookup by the natural key from a
session that works for the whole platform.

Revision ID: 0034
Revises: 0033
"""

from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None

# One block for both directions. It finds each key by its columns, not by its name, and replaces it.
# cols: the columns the key has before the change; extra: what upgrade adds and downgrade removes.
REKEY = """
    DO $$
    DECLARE
        k record;
        found name;
        want text[];
    BEGIN
        FOR k IN SELECT * FROM (VALUES
            ('events', 'alerts',           ARRAY['source', 'external_id'],                  'u'),
            ('events', 'm365_signin_seen', ARRAY['account', 'ip'],                          'p'),
            ('events', 'exposed_accounts', ARRAY['source', 'account'],                      'p'),
            ('events', 'darkweb_records',  ARRAY['source', 'key'],                          'u'),
            ('assets', 'endpoints',        ARRAY['source', 'external_id'],                  'p'),
            ('assets', 'ad_computers',     ARRAY['dn'],                                     'p'),
            ('assets', 'vulnerabilities',  ARRAY['source', 'agent_id', 'cve', 'package'],   'u'),
            ('core',   'connector_status', ARRAY['name'],                                   'p'),
            ('core',   'integrations',     ARRAY['name'],                                   'p')
        ) AS v(s, r, cols, kind)
        LOOP
            want := CASE WHEN __FORWARD__ THEN k.cols ELSE k.cols || ARRAY['customer_id'] END;
            SELECT c.conname INTO STRICT found
            FROM pg_constraint c
            WHERE c.conrelid = format('%I.%I', k.s, k.r)::regclass AND c.contype = k.kind
              AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text) FROM pg_attribute a
                   WHERE a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey))
                  = (SELECT array_agg(x ORDER BY x) FROM unnest(want) AS x);
            EXECUTE format('ALTER TABLE %I.%I DROP CONSTRAINT %I', k.s, k.r, found);
            EXECUTE format('ALTER TABLE %I.%I ADD %s (%s%s)', k.s, k.r,
                           CASE k.kind WHEN 'p' THEN 'PRIMARY KEY' ELSE 'UNIQUE' END,
                           (SELECT string_agg(quote_ident(x), ', ' ORDER BY n)
                            FROM unnest(k.cols) WITH ORDINALITY AS u(x, n)),
                           CASE WHEN __FORWARD__ THEN ', customer_id' ELSE '' END);
        END LOOP;
    END $$
"""


def upgrade() -> None:
    op.execute(REKEY.replace("__FORWARD__", "true"))


def downgrade() -> None:
    # Fails, rightly, if two customers already hold the same natural key: that data cannot go back into one key.
    op.execute(REKEY.replace("__FORWARD__", "false"))
