package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	av "github.com/Autumn-27/artex/internal/authvault"
)

// The database contract requires the enc:v1: prefix. The additional tags are
// outside the base64 alphabet and select the row-bound envelope format.
const (
	boundMarkerPrefix     = secretPrefix + "fixture:"
	boundCredentialPrefix = secretPrefix + "credential:"
)

type vaultMarkerRow struct {
	id, entry string
	version   int64
}

func (r vaultMarkerRow) aad() string {
	return fmt.Sprintf("%s/fixture/%s/%s/%d", colVaultMarker.aad(), r.id, r.entry, r.version)
}

var errVaultMarker = errors.New("vault marker authentication failed")

func (b *secretBox) sealMarker(row vaultMarkerRow, plain string) (string, error) {
	if row.id == "" || row.entry == "" || row.version <= 0 || plain == "" {
		return "", errVaultMarker
	}
	sealed, err := b.encrypt(row.aad(), plain)
	if err != nil {
		return "", err
	}
	return boundMarkerPrefix + strings.TrimPrefix(sealed, secretPrefix), nil
}

func (b *secretBox) openMarker(row vaultMarkerRow, raw string) (string, error) {
	ciphertext, ok := strings.CutPrefix(raw, boundMarkerPrefix)
	if !ok {
		return "", errVaultMarker
	}
	plain, err := b.decrypt(row.aad(), secretPrefix+ciphertext)
	if err != nil {
		// The lower-level error contains the full AAD, including row IDs.
		return "", errVaultMarker
	}
	return plain, nil
}

func credentialRowAAD(row vaultMarkerRow) string {
	return fmt.Sprintf("%s/credential/%s/%s/%d", colVaultMarker.aad(), row.id, row.entry, row.version)
}

func (b *secretBox) sealCredential(row vaultMarkerRow, plain string) (string, error) {
	if row.id == "" || row.entry == "" || row.version <= 0 || plain == "" {
		return "", errVaultMarker
	}
	sealed, err := b.encrypt(credentialRowAAD(row), plain)
	if err != nil {
		return "", err
	}
	return boundCredentialPrefix + strings.TrimPrefix(sealed, secretPrefix), nil
}

func (b *secretBox) openCredential(row vaultMarkerRow, raw string) (string, error) {
	ciphertext, ok := strings.CutPrefix(raw, boundCredentialPrefix)
	if !ok {
		return "", errVaultMarker
	}
	plain, err := b.decrypt(credentialRowAAD(row), secretPrefix+ciphertext)
	if err != nil {
		return "", errVaultMarker
	}
	return plain, nil
}

// Only startup and key rotation may read the old column-only encryption.
// The marker inside the envelope is still verified on every logical read.
// Rewrapping never changes version state, login deadlines or authorization.
func rewrapVaultMarkers(ctx context.Context, tx *sql.Tx, oldBox, newBox *secretBox) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id::text,entry_id::text,version,sealed_ref
 FROM auth_vault_versions WHERE sealed_ref IS NOT NULL ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type update struct {
		row           vaultMarkerRow
		before, after string
		credential    bool
		payload       *av.CredentialPayload
	}
	var changes []update
	for rows.Next() {
		var u update
		if err := rows.Scan(&u.row.id, &u.row.entry, &u.row.version, &u.before); err != nil {
			return 0, err
		}
		var plain string
		switch {
		case strings.HasPrefix(u.before, boundMarkerPrefix):
			plain, err = oldBox.openMarker(u.row, u.before)
			if err == nil && oldBox == newBox {
				continue
			}
		case strings.HasPrefix(u.before, boundCredentialPrefix):
			plain, err = oldBox.openCredential(u.row, u.before)
			if err == nil {
				u.credential = true
				var env credentialEnvelope
				if json.Unmarshal([]byte(plain), &env) == nil {
					u.payload = &env.Payload
				}
			}
			if err == nil && oldBox == newBox && u.payload != nil {
				// Re-verify the row on startup but leave ciphertext and
				// fingerprint untouched when the key is unchanged.
				if _, ferr := newBox.credentialFingerprint(*u.payload); ferr != nil {
					return 0, errVaultMarker
				}
				continue
			}
		case isEncrypted(u.before):
			plain, err = oldBox.open(colVaultMarker, u.before)
		default:
			return 0, errVaultMarker
		}
		if err != nil {
			return 0, errVaultMarker
		}
		if u.credential {
			u.after, err = newBox.sealCredential(u.row, plain)
		} else {
			u.after, err = newBox.sealMarker(u.row, plain)
		}
		if err != nil {
			return 0, err
		}
		changes = append(changes, u)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, u := range changes {
		result, err := tx.ExecContext(ctx, `UPDATE auth_vault_versions SET sealed_ref=$1
 WHERE id=$2 AND entry_id=$3 AND version=$4 AND sealed_ref=$5 AND revoked_at IS NULL`,
			u.after, u.row.id, u.row.entry, u.row.version, u.before)
		if err != nil {
			return 0, err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return 0, errors.New("vault marker changed during rewrap")
		}
		if u.credential && u.payload != nil {
			fp, ferr := newBox.credentialFingerprint(*u.payload)
			if ferr != nil {
				return 0, errVaultMarker
			}
			var owner int64
			var origin string
			if err := tx.QueryRowContext(ctx, `UPDATE auth_vault_entries SET fingerprint=$2
 WHERE id=$1 AND source_kind IN ('proxy','manual')
 RETURNING owner_user_id,origin`, u.row.entry, fp).Scan(&owner, &origin); err != nil {
				if err != sql.ErrNoRows {
					return 0, err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM auth_vault_entry_fingerprints WHERE entry_id=$1`, u.row.entry); err != nil {
				return 0, err
			}
			if err := recordEntryFingerprint(ctx, tx, owner, origin, fp, u.row.entry, u.row.version); err != nil {
				return 0, err
			}
			if err := replaceCookieAnchors(ctx, tx, newBox, u.row.entry, owner, origin, u.payload.Cookies); err != nil {
				return 0, err
			}
		}
	}
	return len(changes), nil
}
