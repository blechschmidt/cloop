package claudecode

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blechschmidt/cloop/pkg/provider"
)

// FuzzEventStream feeds the reader of the CLI's events anything at all, cut up
// any way. A run lives in the same process and its task is settled by what the
// reader returns, so whatever a CLI prints it must not panic, must not hold more
// than it says it does, and must read the same however the pipe delivered it.
func FuzzEventStream(f *testing.F) {
	files, err := filepath.Glob("testdata/*.jsonl")
	if err != nil || len(files) == 0 {
		f.Fatalf("no transcripts to start from: %v", err)
	}
	for i, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		if len(data) > 16<<10 { // small seeds mutate better; the tests read them whole
			data = append(data[:8<<10:8<<10], data[len(data)-8<<10:]...)
		}
		f.Add(data, uint8(7*i+1), i%2 == 0)
	}
	f.Add([]byte("API Error: 401\nPlease run /login\n"), uint8(3), false)
	f.Add([]byte(`{"type":"assistant","message":{"content":"a string"}}`+"\n"+`{"type":"result","result":7}`), uint8(5), true)
	f.Add([]byte(`{"type":"user","message":{"content":[{"type":"tool_result","is_error":true,"content":[{"type":"text","text":"x"}]}]},"parent_tool_use_id":"t"}`), uint8(200), true)

	f.Fuzz(func(t *testing.T, data []byte, size uint8, exited bool) {
		read := func(step int) (string, []provider.Activity) {
			var shown []provider.Activity
			s := newEventStream(func(a provider.Activity) { shown = append(shown, a) }, "/work/project")
			for rest := data; len(rest) > 0; {
				n := min(step, len(rest))
				if wrote, err := s.Write(rest[:n]); wrote != n || err != nil {
					t.Fatalf("Write = %d, %v for %d bytes: the CLI's output would be closed", wrote, err, n)
				}
				rest = rest[n:]
			}
			s.close()
			if s.emit == nil {
				t.Fatal("showing the events panicked")
			}
			if len(s.plain) > maxPlainBytes+1 || len(s.line) > 0 {
				t.Fatalf("held %d bytes that are no events, and %d of a line that has ended", len(s.plain), len(s.line))
			}
			return s.output(exited), shown
		}
		whole, all := read(len(data) + 1)
		pieces, one := read(int(size) + 1)
		if whole != pieces || !slices.Equal(all, one) {
			t.Fatalf("in one piece: %q, %+v\nin pieces of %d: %q, %+v", whole, all, int(size)+1, pieces, one)
		}
	})
}
