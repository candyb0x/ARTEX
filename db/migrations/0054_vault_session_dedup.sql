-- Session deduplication and invalidation linkage for live Auth Session Vault
-- entries. Stores only irreversible server-keyed HMAC digests (never plaintext
-- cookie values or tokens) so concurrent bursts, rolling auxiliary cookies,
-- partial cookie subsets, and logout/401 invalidation resolve against the same
-- logical session without decrypting unrelated entries.

CREATE TABLE auth_vault_entry_fingerprints (
    owner_user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    origin text NOT NULL,
    fingerprint text NOT NULL,
    entry_id uuid NOT NULL REFERENCES auth_vault_entries(id) ON DELETE CASCADE,
    material_version bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_user_id, origin, fingerprint)
);

CREATE INDEX auth_vault_entry_fps_entry
    ON auth_vault_entry_fingerprints(entry_id);

CREATE TABLE auth_vault_cookie_anchors (
    entry_id uuid NOT NULL REFERENCES auth_vault_entries(id) ON DELETE CASCADE,
    owner_user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    origin text NOT NULL,
    cookie_name text NOT NULL,
    value_hmac text NOT NULL,
    is_volatile boolean NOT NULL DEFAULT false,
    PRIMARY KEY (entry_id, cookie_name)
);

CREATE INDEX auth_vault_cookie_anchors_lookup
    ON auth_vault_cookie_anchors(owner_user_id, origin, cookie_name, value_hmac)
    WHERE NOT is_volatile;

-- Backfill existing live entries' current fingerprints so historical rows
-- participate in supersede/invalidation matching immediately after upgrade.
INSERT INTO auth_vault_entry_fingerprints(owner_user_id, origin, fingerprint, entry_id, material_version)
SELECT owner_user_id, origin, fingerprint, id, current_version
FROM auth_vault_entries
WHERE source_kind IN ('proxy', 'manual') AND fingerprint <> ''
ON CONFLICT DO NOTHING;
