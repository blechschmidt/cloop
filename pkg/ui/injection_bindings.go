package ui

// Injection bindings of proxy-only credentials (Task 20537): the hub's side of
// a project leaving it. The binding API, and the egress proxy that presents
// what a binding names, are built on pkg/secretbroker's Bind and
// ProxyCredential.

import (
	"net/http"
	"os"

	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
)

// dropProjectBindings ends every injection binding of a project that is
// leaving the hub. Keyed by path, a binding left standing would have the
// egress proxy present its credential for whatever is registered here next.
//
// The broker is opened without a key: ending a binding writes a stamp and an
// audit row, and opens no payload, so a hub whose operator shell lacks the
// sealing passphrase can still remove a project.
func (s *Server) dropProjectBindings(r *http.Request, entry multiui.ProjectEntry) error {
	if _, err := os.Stat(state.DBPath(s.WorkDir)); err != nil {
		// No control plane yet, so no bindings.
		return nil
	}
	db, err := s.controlPlaneDB()
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := secretstore.New(db)
	if err != nil {
		return err
	}
	b, err := secretbroker.New(store, secretbroker.WithoutKey(), secretbroker.WithAuditor(secretstore.NewAuditor(db)))
	if err != nil {
		return err
	}
	_, err = b.UnbindProject(r.Context(), entry.Path, s.auditActor(r), "the project was removed from the hub")
	// A run of the project still holding a connection on the strength of a
	// binding loses it now, not at the proxy's next check (Task 20541).
	kickEgressBindings()
	return err
}
