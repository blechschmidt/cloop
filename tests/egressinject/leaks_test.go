package egressinject_test

// Searching for the credentials' values wherever a run could have left them.
//
// A value is looked for as it is and in the forms a tool or a person writes
// it in — base64 in both alphabets at every alignment, percent-encoded, a
// private key's PEM lines (redact.Forms, the list the proxy's own scrubber
// uses) — and, so that a form missing from that list cannot hide from a test
// that uses the same list, as its longest run of letters and digits, which
// every escaping that keeps letters and digits keeps too: JSON's &, a
// shell's quoting. A finding names where and which credential, never the
// value.
//
// A sandbox dump is hundreds of megabytes, and there are a few hundred
// forms, so the search is one pass: each position's next eight bytes are
// looked up in a bitmap of every form's first eight, and only a hit is
// compared in full.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/blechschmidt/cloop/pkg/redact"
)

// form is one form of one value, and what it is a form of.
type form struct {
	text []byte
	what string
}

// needles is every form of every value the search looks for.
type needles struct {
	forms  []form
	byKey  map[uint64][]int
	bitmap []uint64
	maxLen int
	values int
}

const bitmapBits = 1 << 22

func newNeedles() *needles {
	return &needles{byKey: map[uint64][]int{}, bitmap: make([]uint64, bitmapBits/64)}
}

func keyHash(k uint64) uint64 { return (k * 0x9E3779B97F4A7C15) >> (64 - 22) }

func (n *needles) push(text, what string) {
	if len(text) < 8 {
		return
	}
	for _, f := range n.forms {
		if string(f.text) == text {
			return
		}
	}
	n.forms = append(n.forms, form{text: []byte(text), what: what})
	k := binary.LittleEndian.Uint64([]byte(text[:8]))
	n.byKey[k] = append(n.byKey[k], len(n.forms)-1)
	h := keyHash(k)
	n.bitmap[h>>6] |= 1 << (h & 63)
	if len(text) > n.maxLen {
		n.maxLen = len(text)
	}
}

// add looks for value, which what describes ("the bearer token").
func (n *needles) add(what, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	n.values++
	for _, f := range redact.Forms(value) {
		n.push(f.Text, what+", "+f.Kind)
	}
	if core := alnumCore(value); len(core) >= 12 {
		n.push(core, what+", its letters and digits")
	}
}

// alnumCore is the longest run of ASCII letters and digits in v.
func alnumCore(v string) string {
	best, start := "", -1
	for i := 0; i <= len(v); i++ {
		alnum := i < len(v) && (v[i] >= 'a' && v[i] <= 'z' || v[i] >= 'A' && v[i] <= 'Z' || v[i] >= '0' && v[i] <= '9')
		switch {
		case alnum && start < 0:
			start = i
		case !alnum && start >= 0:
			if i-start > len(best) {
				best = v[start:i]
			}
			start = -1
		}
	}
	return best
}

// finder searches one stream, written to it in pieces.
type finder struct {
	n    *needles
	tail []byte
	hits map[string]bool
}

func (n *needles) finder() *finder { return &finder{n: n, hits: map[string]bool{}} }

func (f *finder) Write(p []byte) (int, error) {
	buf := make([]byte, 0, len(f.tail)+len(p))
	buf = append(append(buf, f.tail...), p...)
	f.search(buf)
	keep := f.n.maxLen - 1
	if keep > len(buf) {
		keep = len(buf)
	}
	f.tail = append(f.tail[:0], buf[len(buf)-keep:]...)
	return len(p), nil
}

func (f *finder) search(buf []byte) {
	n := f.n
	for i := 0; i+8 <= len(buf); i++ {
		k := binary.LittleEndian.Uint64(buf[i:])
		h := keyHash(k)
		if n.bitmap[h>>6]&(1<<(h&63)) == 0 {
			continue
		}
		for _, idx := range n.byKey[k] {
			if bytes.HasPrefix(buf[i:], n.forms[idx].text) {
				f.hits[n.forms[idx].what] = true
			}
		}
	}
}

// found is what the stream held, sorted.
func (f *finder) found() []string {
	out := make([]string, 0, len(f.hits))
	for w := range f.hits {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

// leak is one place a value was found.
type leak struct {
	where string
	what  []string
}

func (l leak) String() string { return l.where + " holds " + strings.Join(l.what, "; ") }

// inBytes searches data.
func (n *needles) inBytes(where string, data []byte) []leak {
	f := n.finder()
	_, _ = f.Write(data)
	if hits := f.found(); len(hits) > 0 {
		return []leak{{where, hits}}
	}
	return nil
}

// inReader searches what r holds.
func (n *needles) inReader(where string, r io.Reader) ([]leak, error) {
	f := n.finder()
	if _, err := io.Copy(f, r); err != nil {
		return nil, fmt.Errorf("read %s: %w", where, err)
	}
	if hits := f.found(); len(hits) > 0 {
		return []leak{{where, hits}}, nil
	}
	return nil, nil
}

// inTar searches each entry of a tar stream, prefixing its name with where.
// It also returns the entries named in keep, whole.
func (n *needles) inTar(where string, r io.Reader, keep ...string) (leaks []leak, kept map[string][]byte, entries int, err error) {
	kept = map[string][]byte{}
	tr := tar.NewReader(bufio.NewReaderSize(r, 1<<20))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return leaks, kept, entries, nil
		}
		if err != nil {
			return leaks, kept, entries, fmt.Errorf("%s: entry %d: %w", where, entries, err)
		}
		entries++
		var body io.Reader = tr
		var copyOf *bytes.Buffer
		for _, k := range keep {
			if hdr.Name == k {
				copyOf = &bytes.Buffer{}
				body = io.TeeReader(tr, copyOf)
			}
		}
		l, err := n.inReader(where+":"+hdr.Name, body)
		if err != nil {
			return leaks, kept, entries, err
		}
		leaks = append(leaks, l...)
		if copyOf != nil {
			kept[hdr.Name] = copyOf.Bytes()
		}
	}
}

// inTree searches every regular file under root. A git repository's objects
// are searched as git reads them, uncompressed, besides as they are stored.
func (n *needles) inTree(root string) ([]leak, int, error) {
	var leaks []leak
	files := 0
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if e.IsDir() {
			if e.Name() == ".git" || strings.HasSuffix(e.Name(), ".git") {
				if _, err := os.Stat(filepath.Join(path, "objects")); err == nil {
					l, err := n.inGitObjects(path)
					if err != nil {
						return err
					}
					leaks = append(leaks, l...)
				}
			}
			return nil
		}
		if !e.Type().IsRegular() {
			return nil
		}
		fh, err := os.Open(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// Gone since it was listed: a database's -shm or -wal file,
				// removed as its last connection closed.
				return nil
			}
			return err
		}
		defer fh.Close()
		files++
		l, err := n.inReader(path, fh)
		leaks = append(leaks, l...)
		return err
	})
	return leaks, files, err
}

// inGitObjects searches every object of the repository at gitDir, as git
// reads it: commits, trees and blobs, packed or loose, uncompressed.
func (n *needles) inGitObjects(gitDir string) ([]leak, error) {
	cmd := exec.Command("git", "--git-dir", gitDir, "cat-file", "--batch-all-objects", "--batch")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	leaks, rerr := n.inReader(gitDir+" (its objects)", out)
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git cat-file in %s: %v: %s", gitDir, err, stderr.String())
	}
	return leaks, rerr
}

// TestTheLeakScannerFindsEveryForm holds the search to what the suite relies
// on it for: a value planted as it is, base64-encoded at every alignment,
// percent-encoded, JSON-escaped or as a PEM line is found, at every place a
// stream can be cut between two writes, inside a tar entry and inside a git
// object, compressed or packed; and a text without it is not. It runs
// without Docker, so a broken search fails on every machine.
func TestTheLeakScannerFindsEveryForm(t *testing.T) {
	value := "pw" + "Zq8Kx2Lm9Np4Rt7Vw1Yb3Hc6" + `+/&"=<` + "Jd5Fg8Sk2Lp0"
	key := "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg", 1) +
		"\nQ7xYzk1Pq9Rv3Lm8Wn2Ks6Hd0Tf4Ga7Jb5Ec1Xu9Iy3Oo8Vp2Nq6Mr0Ls4Kt8Ju\n-----END PRIVATE KEY-----\n"
	n := newNeedles()
	n.add("the planted value", value)
	n.add("the planted key", key)
	if n.values != 2 || len(n.forms) < 10 {
		t.Fatalf("%d values, %d forms", n.values, len(n.forms))
	}
	quoted, _ := json.Marshal(value)
	forms := map[string]string{
		"as it is":              value,
		"base64":                base64.StdEncoding.EncodeToString([]byte(value)),
		"base64 at offset 1":    base64.StdEncoding.EncodeToString([]byte("x" + value)),
		"base64url at offset 2": base64.URLEncoding.EncodeToString([]byte("xy" + value)),
		"percent-encoded":       url.QueryEscape(value),
		"JSON-escaped":          string(quoted),
		"a PEM line":            "Q7xYzk1Pq9Rv3Lm8Wn2Ks6Hd0Tf4Ga7Jb5Ec1Xu9Iy3Oo8Vp2Nq6Mr0Ls4Kt8Ju",
	}
	for name, form := range forms {
		data := []byte("before " + form + " after")
		if len(n.inBytes(name, data)) == 0 {
			t.Errorf("%s: not found", name)
		}
		for cut := 1; cut < len(data); cut++ {
			f := n.finder()
			_, _ = f.Write(data[:cut])
			_, _ = f.Write(data[cut:])
			if len(f.found()) == 0 {
				t.Errorf("%s, written in two pieces cut at %d: not found", name, cut)
				break
			}
		}
	}
	if l := n.inBytes("clean", []byte("nothing here but "+strings.Repeat("Zq8Kx2", 2)+" and pw+/&")); len(l) != 0 {
		t.Errorf("found %v in a text without the value", l)
	}

	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for name, body := range map[string]string{"clean.txt": "nothing", "dir/leak.txt": strings.Repeat("x", 70000) + value} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	leaks, kept, entries, err := n.inTar("archive", &archive, "clean.txt")
	if err != nil || entries != 2 || len(leaks) != 1 || leaks[0].where != "archive:dir/leak.txt" || string(kept["clean.txt"]) != "nothing" {
		t.Errorf("tar: %v, %d entries, leaks %v, kept %q", err, entries, leaks, kept["clean.txt"])
	}

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	env := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t",
		"GIT_AUTHOR_EMAIL=t@t.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t.invalid")
	if err := os.WriteFile(filepath.Join(repo, "f.txt"), []byte("deep in a blob: "+value+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "f.txt"}, {"commit", "-q", "-m", "plant"}, {"gc", "-q"}} {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = repo, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if err := os.Remove(filepath.Join(repo, "f.txt")); err != nil {
		t.Fatal(err)
	}
	leaks, _, err = n.inTree(repo)
	if err != nil || len(leaks) != 1 || !strings.HasSuffix(leaks[0].where, ".git (its objects)") {
		t.Errorf("a value only in a packed git object: %v %v", leaks, err)
	}
}
