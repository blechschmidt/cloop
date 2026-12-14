package openrouter_test

// leaks_test.go: looking for a key everywhere it must not be.

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// needle is one form a key could be written in, and whose key it is.
type needle struct {
	whose string
	text  string
}

// needlesFor is every form of each key a tool writes one in: as it is, in
// base64 (standard and URL-safe, at each alignment), percent-encoded — and
// its 64 hexadecimal digits alone, as a tool that drops the sk-or-v1- prefix
// would leave them.
func needlesFor(keys map[string]string) []needle {
	var out []needle
	for whose, key := range keys {
		for _, f := range redact.Forms(key) {
			out = append(out, needle{whose: whose + " (" + f.Kind + ")", text: f.Text})
		}
		if body, ok := strings.CutPrefix(key, "sk-or-v1-"); ok {
			out = append(out, needle{whose: whose + " (its digits)", text: body})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].text < out[j].text })
	return out
}

// found reports the needles data holds.
func found(data []byte, needles []needle) []string {
	var out []string
	for _, n := range needles {
		if bytes.Contains(data, []byte(n.text)) {
			out = append(out, n.whose)
		}
	}
	return out
}

// searchTree reads every regular file under root and reports each one holding
// a needle. A file that is gone by the time it is opened — SQLite removes its
// -shm and -wal files when the last connection closes — is skipped, as
// WalkDir skips one gone before it is listed.
func searchTree(t *testing.T, root string, needles []needle) (files int, hits []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		files++
		for _, whose := range found(data, needles) {
			hits = append(hits, fmt.Sprintf("%s holds %s", path, whose))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("search %s: %v", root, err)
	}
	return files, hits
}

// searchRows reads every row of table in the database at path and reports
// each one holding a needle, and how many rows there were.
func (s *scene) searchRows(path, table string, needles []needle) (rows int, hits []string) {
	s.t.Helper()
	all := s.query(path, "SELECT * FROM "+table)
	for i, row := range all {
		for _, whose := range found([]byte(strings.Join(row, "\x00")), needles) {
			hits = append(hits, fmt.Sprintf("row %d of %s in %s holds %s", i+1, table, path, whose))
		}
	}
	return len(all), hits
}

// deviceDatabases are the state databases under the device's work root: its
// copy of the project, which the run wrote its history and provider calls to.
func (s *scene) deviceDatabases() []string {
	s.t.Helper()
	var out []string
	_ = filepath.WalkDir(s.devRoot, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "state.db" && filepath.Base(filepath.Dir(path)) == ".cloop" {
			out = append(out, path)
		}
		return nil
	})
	return out
}
