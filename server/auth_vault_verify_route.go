package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// vaultVerifyRoute owns the two routes that may perform a network verification.
// Synthetic binding verification keeps the original in-transaction offline
// path; live entry/binding verification runs prepared -> network -> finalize so
// no database row lock is held across the external request.
func (s *Server) vaultVerifyRoute(w http.ResponseWriter, r *http.Request, action string) {
	w.Header().Set("Cache-Control", "no-store")
	if s.m == nil || s.m.vault == nil {
		writeVaultError(w, missingVault)
		return
	}
	v := s.m.vault
	p, ok := requestPrincipal(r)
	if !ok || p.UserID <= 0 || p.Method == AuthLegacyToken || !v.enabled {
		writeVaultError(w, deniedVault)
		return
	}
	if action == "entry_verify" && !v.live {
		writeVaultError(w, vaultError{409, "CHANNEL_UNSUPPORTED"})
		return
	}
	taskRaw := r.PathValue("id")
	taskID, err := strconv.ParseInt(taskRaw, 10, 64)
	if action == "verify" && (err != nil || taskID <= 0 || taskRaw != strconv.FormatInt(taskID, 10)) {
		writeVaultError(w, invalidVault)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if action == "verify" {
		// Authenticate and authorize the task/binding before revealing whether
		// the target entry is live or synthetic.
		bid := r.PathValue("bid")
		authCtx, authCancel := context.WithTimeout(ctx, 5*time.Second)
		var source string
		source, err = func() (string, error) {
			tx, err := v.pg.BeginTx(authCtx, nil)
			if err != nil {
				return "", err
			}
			defer tx.Rollback()
			if _, err := loadVaultTask(authCtx, tx, taskID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return "", deniedVault
				}
				return "", err
			}
			view, manage, err := v.access(authCtx, tx, p.UserID, taskID)
			if err != nil {
				return "", err
			}
			if !view || !manage {
				return "", deniedVault
			}
			if !vaultUUID(bid) {
				return "", missingVault
			}
			if err := tx.QueryRowContext(authCtx, `SELECT e.source_kind FROM task_auth_sessions b JOIN auth_vault_entries e ON e.id=b.entry_id
 WHERE b.task_id=$1 AND b.id=$2 AND b.revoked_at IS NULL`, taskID, bid).Scan(&source); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return "", missingVault
				}
				return "", err
			}
			return source, nil
		}()
		authCancel()
		if err != nil {
			writeVaultError(w, err)
			return
		}
		if source == "synthetic" && v.live {
			writeVaultError(w, missingVault)
			return
		}
		if source == "synthetic" {
			s.vaultAPI(w, r, action)
			return
		}
		if !v.live {
			writeVaultError(w, vaultError{409, "CHANNEL_UNSUPPORTED"})
			return
		}
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		writeVaultError(w, deniedVault)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(body) > 4096 {
		writeVaultError(w, invalidVault)
		return
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && string(trimmed) != "{}" {
		writeVaultError(w, invalidVault)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !vaultUUID(key) {
		writeVaultError(w, invalidVault)
		return
	}
	revision, err := strconv.ParseInt(strings.Trim(r.Header.Get("If-Match"), "\""), 10, 64)
	if err != nil || revision < 1 {
		writeVaultError(w, staleVault)
		return
	}
	now := time.Now().UTC()
	idem := newVaultIdem(p.UserID, key, r.Method, r.URL.Path, r.Header.Get("If-Match"), body)
	var reply vaultResponse
	var affected []int64
	if action == "entry_verify" {
		eid := r.PathValue("eid")
		if !vaultUUID(eid) {
			writeVaultError(w, missingVault)
			return
		}
		reply, _, affected, err = v.verifyLiveEntryByID(ctx, p.UserID, eid, revision, p.UserID, idem, now)
	} else {
		bid := r.PathValue("bid")
		reply, _, affected, err = v.verifyLiveBinding(ctx, p.UserID, taskID, bid, revision, idem, now)
	}
	if err != nil {
		writeVaultError(w, err)
		return
	}
	for _, id := range affected {
		if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok {
			t.Notify()
		}
	}
	writeJSON(w, 200, reply)
}
