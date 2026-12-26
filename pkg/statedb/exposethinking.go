package statedb

// exposethinking.go: the project's "expose thinking" option (Task 20559) —
// whether a run shows, while it works, what the model thinks and does.
//
// It is stored the way follow_builds is (runbuild.go), and for the same
// reason: the dashboard switches it while a run saves its tasks every few
// seconds, and neither side's save may put back a copy it read before the
// other's change. It also keeps the option a person's to switch: a project is
// exposed because somebody asked for it, never because an older copy of its
// state was saved.

import (
	"database/sql"
	"errors"
	"fmt"
)

const metaExposeThinking = "expose_thinking"

// SaveExposeThinking stores the project's "expose thinking" option.
func (d *DB) SaveExposeThinking(on bool) error {
	value := ""
	if on {
		value = "1"
	}
	return d.saveMetaValue(metaExposeThinking, value, "expose-thinking option")
}

// ExposeThinking reads the option alone. A run asks it at every call to a model
// and every few seconds in between, where loading the whole project would be
// waste.
func (d *DB) ExposeThinking() (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var value string
	err := d.conn.QueryRow(`SELECT value FROM metadata WHERE key=?`, metaExposeThinking).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("statedb: read expose-thinking option: %w", classifyDriverErr(err))
	}
	return value == "1", nil
}
