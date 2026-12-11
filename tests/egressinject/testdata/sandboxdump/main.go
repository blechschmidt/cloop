// Command sandboxdump writes everything a sandbox holds to standard output as
// one tar stream, for tests/egressinject to search for credentials that must
// never be there. The suite runs it in a live sandbox with
//
//	docker exec --privileged -u 0 <container> /usr/local/bin/sandboxdump
//
// so it reads as root with every capability, more than the workload itself
// may: a file only root can read, another process's environment and its
// memory are all in reach. The stream holds
//
//	fs/<path>                    every regular file, outside /proc, /sys and /dev
//	proc/<pid>/environ           each process's environment
//	proc/<pid>/cmdline           its arguments
//	proc/<pid>/fds               where each of its file descriptors points
//	proc/<pid>/mem/<start>-<end> each region of its memory that can hold
//	                             what the process received: every writable or
//	                             anonymous mapping, and a deleted file's. A
//	                             read-only mapping of a file on disk is that
//	                             file, which fs/ already holds.
//	summary.json                 what was read, and what could not be
//
// It lives under testdata so `go build ./...` and the orphan check never see
// it; the suite builds it, statically, for the sandbox image.
package main

import (
	"archive/tar"
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// summary is the stream's last entry.
type summary struct {
	Files     int   `json:"files"`
	FileBytes int64 `json:"file_bytes"`
	// Processes maps a pid to its command line and the bytes of its memory
	// that were read, so the suite can tell a process it searched from one
	// it only listed.
	Processes map[string]proc `json:"processes"`
	// Errors are what could not be read, at most maxErrors of them.
	Errors     []string `json:"errors"`
	ErrorCount int      `json:"error_count"`
}

type proc struct {
	Cmdline  string `json:"cmdline"`
	MemBytes int64  `json:"mem_bytes"`
	Regions  int    `json:"regions"`
}

const (
	maxErrors = 200
	chunk     = 1 << 20
)

type dumper struct {
	tw  *tar.Writer
	sum summary
	buf []byte
}

func (d *dumper) fail(format string, args ...any) {
	d.sum.ErrorCount++
	if len(d.sum.Errors) < maxErrors {
		d.sum.Errors = append(d.sum.Errors, fmt.Sprintf(format, args...))
	}
}

// add writes a small entry from memory.
func (d *dumper) add(name string, data []byte) error {
	if err := d.tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg,
		Format: tar.FormatPAX}); err != nil {
		return err
	}
	_, err := d.tw.Write(data)
	return err
}

// copyAt writes an entry of exactly size bytes read from r at off, padding
// with zeros what cannot be read so the stream stays whole. It returns how
// many bytes were really read.
func (d *dumper) copyAt(name string, r io.ReaderAt, off, size int64) (int64, error) {
	if err := d.tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, Typeflag: tar.TypeReg,
		Format: tar.FormatPAX}); err != nil {
		return 0, err
	}
	var read int64
	var readErr error
	for pos := int64(0); pos < size; {
		n := int64(len(d.buf))
		if size-pos < n {
			n = size - pos
		}
		b := d.buf[:n]
		got := 0
		if readErr == nil {
			got, readErr = r.ReadAt(b, off+pos)
			if errors.Is(readErr, io.EOF) && int64(got) == n {
				readErr = nil
			}
		}
		read += int64(got)
		for i := got; i < len(b); i++ {
			b[i] = 0
		}
		if _, err := d.tw.Write(b); err != nil {
			return read, err
		}
		pos += n
	}
	if readErr != nil {
		d.fail("%s: read %d of %d bytes: %v", name, read, size, readErr)
	}
	return read, nil
}

// files walks the filesystem from /.
func (d *dumper) files() error {
	skip := map[string]bool{"/proc": true, "/sys": true, "/dev": true}
	return filepath.WalkDir("/", func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			d.fail("walk %s: %v", path, err)
			if e != nil && e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if e.IsDir() {
			if skip[path] {
				return fs.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			d.fail("open %s: %v", path, err)
			return nil
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			d.fail("stat %s: %v", path, err)
			return nil
		}
		n, err := d.copyAt("fs"+path, f, 0, info.Size())
		if err != nil {
			return err
		}
		d.sum.Files++
		d.sum.FileBytes += n
		return nil
	})
}

// worthReading reports whether a mapping can hold what the process received
// rather than a file's bytes the filesystem walk read already.
func worthReading(perms, inode, path string) bool {
	if len(perms) < 2 || perms[0] != 'r' {
		return false
	}
	switch path {
	case "[vvar]", "[vvar_vclock]", "[vsyscall]":
		return false
	}
	return perms[1] == 'w' || inode == "0" || strings.HasSuffix(path, " (deleted)")
}

// processes dumps every process but this one.
func (d *dumper) processes() error {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	self := strconv.Itoa(os.Getpid())
	var pids []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && e.Name() != self {
			pids = append(pids, n)
		}
	}
	sort.Ints(pids)
	for _, pid := range pids {
		if err := d.process(strconv.Itoa(pid)); err != nil {
			return err
		}
	}
	return nil
}

func (d *dumper) process(pid string) error {
	base := "/proc/" + pid
	p := proc{}
	for _, f := range []string{"environ", "cmdline"} {
		data, err := os.ReadFile(base + "/" + f)
		if err != nil {
			d.fail("read %s/%s: %v", base, f, err)
			continue
		}
		if f == "cmdline" {
			p.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
		}
		if err := d.add("proc/"+pid+"/"+f, data); err != nil {
			return err
		}
	}
	if fds, err := os.ReadDir(base + "/fd"); err == nil {
		var b strings.Builder
		for _, fd := range fds {
			target, _ := os.Readlink(base + "/fd/" + fd.Name())
			fmt.Fprintf(&b, "%s -> %s\n", fd.Name(), target)
		}
		if err := d.add("proc/"+pid+"/fds", []byte(b.String())); err != nil {
			return err
		}
	}
	maps, err := os.Open(base + "/maps")
	if err != nil {
		d.fail("open %s/maps: %v", base, err)
		d.sum.Processes[pid] = p
		return nil
	}
	defer maps.Close()
	mem, err := os.Open(base + "/mem")
	if err != nil {
		d.fail("open %s/mem: %v", base, err)
		d.sum.Processes[pid] = p
		return nil
	}
	defer mem.Close()
	sc := bufio.NewScanner(maps)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		// start-end perms offset dev inode [path]
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		path := ""
		if len(fields) > 5 {
			path = strings.Join(fields[5:], " ")
		}
		if !worthReading(fields[1], fields[4], path) {
			continue
		}
		lo, hi, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		if err1 != nil || err2 != nil || end <= start || start > 1<<62 {
			continue
		}
		n, err := d.copyAt(fmt.Sprintf("proc/%s/mem/%x-%x", pid, start, end), mem, int64(start), int64(end-start))
		if err != nil {
			return err
		}
		p.MemBytes += n
		p.Regions++
	}
	d.sum.Processes[pid] = p
	return nil
}

func main() {
	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	d := &dumper{tw: tar.NewWriter(w), buf: make([]byte, chunk), sum: summary{Processes: map[string]proc{}}}
	// Processes first: their memory is what changes while the walk runs.
	if err := d.processes(); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxdump:", err)
		os.Exit(1)
	}
	if err := d.files(); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxdump:", err)
		os.Exit(1)
	}
	raw, _ := json.MarshalIndent(d.sum, "", "  ")
	if err := d.add("summary.json", raw); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxdump:", err)
		os.Exit(1)
	}
	if err := d.tw.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxdump:", err)
		os.Exit(1)
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "sandboxdump:", err)
		os.Exit(1)
	}
}
