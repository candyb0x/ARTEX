-- Optional capture denylist for the Auth Session Vault.
-- By default, live mode captures authentication credentials from all proxy
-- traffic on a parallel tap pipeline; entries in auth_vault_denylist exclude
-- matching domains, subdomains, exact hosts, origins or CIDRs from capture
-- and agent session discovery/usage.

CREATE TABLE auth_vault_denylist (
    id uuid PRIMARY KEY,
    owner_user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pattern text NOT NULL,
    match_kind text NOT NULL CHECK (match_kind IN ('domain','subdomain','exact_host','origin','cidr')),
    normalized text NOT NULL,
    note text NOT NULL DEFAULT '',
    revision bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_user_id, match_kind, normalized)
);

CREATE INDEX auth_vault_denylist_owner
    ON auth_vault_denylist(owner_user_id, created_at DESC);
