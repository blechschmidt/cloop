package secretstore

import (
	"testing"

	"github.com/blechschmidt/cloop/pkg/statedb"
)

// TestBindingRowsFailClosed: a row edited by hand reads as no wider than it
// was written. An end or a suspension stamped with something that is not a
// time still ended or suspended the binding; destinations that are not JSON
// name nothing; and a destination that no longer passes the rules — a bare
// wildcard, cleartext, a loopback address — is dropped, not presented.
func TestBindingRowsFailClosed(t *testing.T) {
	ib := toInjectionBinding(statedb.InjectionBindingRow{ID: "ibd_1", SecretID: "s", ProjectID: "/p",
		Destinations: "not json", UnboundAt: "yesterday"})
	if ib.Standing() || ib.Active() || len(ib.Destinations) != 0 {
		t.Errorf("garbled row: %+v", ib)
	}
	// Whitespace is a stamp too: the SQL reads anything but '' as ended.
	ib = toInjectionBinding(statedb.InjectionBindingRow{ID: "ibd_ws", SecretID: "s", ProjectID: "/p",
		UnboundAt: " ", Destinations: `[{"scheme":"https","host":"api.example.com","port":443}]`})
	if ib.Standing() || ib.Active() {
		t.Errorf("a whitespace stamp read as standing: %+v", ib)
	}
	ib = toInjectionBinding(statedb.InjectionBindingRow{ID: "ibd_2", SecretID: "s", ProjectID: "/p",
		SuspendedAt: "?", Destinations: `[{"scheme":"https","host":"api.example.com","port":443}]`})
	if !ib.Standing() || ib.Active() {
		t.Errorf("a garbled suspension stamp: %+v", ib)
	}
	ib = toInjectionBinding(statedb.InjectionBindingRow{ID: "ibd_3", SecretID: "s", ProjectID: "/p", Destinations: `[
		{"scheme":"https","host":"*","port":443},
		{"scheme":"http","host":"api.example.com","port":80},
		{"scheme":"https","host":"127.0.0.1","port":443},
		{"scheme":"https","host":"*.co.uk","port":443},
		{"scheme":"https","host":"API.example.com","port":0}]`})
	if len(ib.Destinations) != 1 || ib.Destinations[0].String() != "https://api.example.com:443" {
		t.Errorf("hand-edited destinations: %+v", ib.Destinations)
	}
}
