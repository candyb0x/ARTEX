package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// The fixture tag distinguishes row-bound markers from legacy column-only encryption.
const boundMarkerPrefix = secretPrefix + "fixture:"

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
		case isEncrypted(u.before):
			plain, err = oldBox.open(colVaultMarker, u.before)
		default:
			return 0, errVaultMarker
		}
		if err != nil {
			return 0, errVaultMarker
		}
		u.after, err = newBox.sealMarker(u.row, plain)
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
	}
	return len(changes), nil
}
