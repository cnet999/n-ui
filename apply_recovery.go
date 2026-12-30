package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
)

// The kernel releases this lease even if the panel exits between switching
// Caddyfile and committing panel.db. Never unlink the lock file.
func tryFileLease(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	locked, err := tryApplyLock(f)
	if err != nil || !locked {
		f.Close()
		return nil, err
	}
	return f, nil
}

type pendingApply struct {
	Previous   []byte
	NextHash   string
	WasRunning bool
}

func clearApplyJournal() error {
	_, err := db.Exec("DELETE FROM kv WHERE k='pending_apply'")
	return err
}

func readApplyJournal() (*pendingApply, error) {
	raw, err := get("pending_apply")
	if err != nil || raw == "" {
		return nil, err
	}
	var record pendingApply
	if err := json.Unmarshal([]byte(raw), &record); err != nil {
		return nil, err
	}
	if len(record.NextHash) != 64 {
		return nil, errors.New("配置恢复记录不完整")
	}
	return &record, nil
}

// On systemd pre-start the core is not listening yet. On panel recovery
// reconcile the already running process before acknowledging the journal.
// When preStart is true, the caller MUST already hold core/.sync-lease (withSyncLock).
func recoverApply(preStart bool) (useStaged bool, err error) {
	record, err := readApplyJournal()
	if record == nil || err != nil {
		return false, err
	}
	var lease *os.File
	var restoredPrev bool

	restoreUnderSyncLock := func() error {
		record, err = readApplyJournal()
		if record == nil || err != nil {
			return err
		}
		lease, err = tryFileLease("core/.apply-lock")
		if err != nil {
			return err
		}
		if lease == nil {
			if !preStart {
				return errors.New("配置正在应用")
			}
			data, readErr := os.ReadFile(conf)
			if readErr != nil {
				return readErr
			}
			if digest(data) == record.NextHash {
				useStaged = true
				return nil
			}
			if bytes.Equal(data, record.Previous) {
				return nil // rollback restart: check expiry normally
			}
			return errors.New("启动配置与当前应用记录不一致")
		}
		// Re-check journal after acquiring core/.apply-lock.
		record, err = readApplyJournal()
		if record == nil || err != nil {
			return err
		}
		if record.Previous == nil {
			if rmErr := os.Remove(conf); rmErr != nil && !os.IsNotExist(rmErr) {
				return rmErr
			}
			return nil
		}
		if wErr := atomic(conf, record.Previous, 0640); wErr != nil {
			return wErr
		}
		restoredPrev = true
		// Before reloading a recovered Caddyfile, strip any accounts that expired
		// while the interrupted apply journal was pending so reload never revives them.
		if !preStart && record.WasRunning {
			changed, _, syncErr := syncCoreCaddyfileLocked(false, false)
			if syncErr != nil {
				return syncErr
			}
			if changed {
				if synced, rErr := os.ReadFile(conf); rErr == nil {
					record.Previous = synced
					if j, mErr := json.Marshal(record); mErr == nil {
						if sErr := set("pending_apply", string(j)); sErr != nil {
							return sErr
						}
					}
				}
			}
		}
		return nil
	}

	if preStart {
		// Caller (syncCoreCaddyfile) already holds core/.sync-lease.
		err = restoreUnderSyncLock()
	} else {
		// Acquire core/.sync-lease BEFORE core/.apply-lock (non-blocking) so a concurrent
		// pre-start sync can never observe core/.apply-lock held while conf still holds next.
		err = withSyncLock(restoreUnderSyncLock)
	}
	if lease != nil {
		defer lease.Close()
	}
	if err != nil || useStaged || lease == nil || record == nil {
		return useStaged, err
	}
	if !preStart && running() {
		op := "stop"
		if record.WasRunning && restoredPrev {
			op = "reload-or-restart"
		}
		if err := service(op); err != nil {
			return false, err
		}
	}
	if err := clearApplyJournal(); err != nil {
		return false, err
	}
	if preStart && record.Previous == nil {
		return false, errors.New("首次配置应用被中断，请重新应用后启动核心")
	}
	return false, nil
}
