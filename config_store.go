package main

// Commit the live configuration, pending path and deletion of obsolete links
// together, after the core has accepted the new configuration.
func commitConfig(data []byte, nextPath *string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("INSERT OR REPLACE INTO kv VALUES('config',?)", string(data)); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM kv WHERE k IN ('draft','pending_apply','reload_pending')"); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM subscriptions WHERE account_id NOT IN (SELECT json_extract(value,'$.ID') FROM json_each(?, '$.Accounts') WHERE json_extract(value,'$.ID') IS NOT NULL)", string(data)); err != nil {
		return err
	}
	if nextPath != nil {
		if _, err = tx.Exec("INSERT OR REPLACE INTO kv VALUES('panel_path',?)", *nextPath); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if nextPath != nil {
		pathMu.Lock()
		cachedPath = *nextPath
		pathMu.Unlock()
	}
	invalidateExpiryCache()
	return nil
}
