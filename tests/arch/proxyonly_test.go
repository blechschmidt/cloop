package arch_test

// Proxy-only credentials are never delivered (Task 20537).
//
// An egress_credential secret is presented by the hub's egress proxy on a
// run's behalf, and no grant, lease, environment variable, credential file,
// kubeconfig or Material — nothing that reaches an executor — may carry it.
// pkg/secretbroker enforces that at one choke point, openSealed, which every
// opening of a secret's payload goes through and which refuses the kind to
// every use but the proxy's. A choke point is only as good as the number of
// ways around it, so this gate holds the ways shut:
//
//   - TestSecretPayloadsOpenOnlyThroughTheChokePoint: the decryptors
//     (OpenEnvelope, Unseal, openWith) are named — called, or taken as a
//     value — only by openSealed and by the key-management files, which never
//     name the secrets set; outside the package, only by the classified
//     sealed stores of other sets.
//   - TestTheChokePointAsksBeforeItOpens: openSealed's first statement is the
//     use check, ahead of the decryption.
//   - TestOnlyTheProxyAccessorOpensForTheProxy: useProxy is named only by
//     ProxyCredential and by payloadUse's own methods; no payloadUse is made
//     by conversion or declared anywhere else.
//   - TestNoDeliveryPathReachesTheProxyAccessor: no function or package-level
//     value of the package that takes or returns a Material, a Lease, a
//     Delivery, a Mount, a credential file, a binding or an executor spec can
//     reach ProxyCredential, and ProxyCredential returns none of them.
//   - TestProxyCredentialConsumersAreClassified: outside the package, what
//     ProxyCredential hands out — and the parser and types that hold it — is
//     used only by the packages listed here, each with why it never writes it
//     into a workload.
//
// Every check walks whole files, package-level declarations included, so a
// closure in a var initializer is seen as a function body is.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// keyManagementFiles are the files of pkg/secretbroker that implement the
// sealers — the keyring, the legacy cipher, the KMS root, the key checks —
// and may name the decryptors. None of them may name the secrets set: they
// open what they are handed, never a Secret.
var keyManagementFiles = map[string]bool{
	"envelope.go": true, "cipher.go": true, "keyring.go": true, "kms.go": true, "keycheck.go": true,
}

// decryptors are the names that open sealed bytes.
var decryptors = map[string]bool{"OpenEnvelope": true, "Unseal": true, "openWith": true}

// foreignOpeners are the files outside pkg/secretbroker that may call
// OpenEnvelope, each with why: they open their own sets, never the secrets
// set.
var foreignOpeners = map[string]string{
	"pkg/hubca/store.go":               "the hub CA's private keys, sealed under SetHubTLS",
	"pkg/sessionstore/sessionstore.go": "session refresh tokens, sealed under SetSessions",
}

// foreignSecretsSet are the files outside pkg/secretbroker that may name
// secretbroker.SetSecrets, each with why.
var foreignSecretsSet = map[string]string{
	"pkg/secretstore/keys.go": "the associated data rotation re-wraps a row's data key under; rotation never " +
		"opens the payload",
}

// proxyCredentialConsumers are the packages outside pkg/secretbroker that may
// call ProxyCredential or hold what it returns, each with why it never puts it
// into a workload.
var proxyCredentialConsumers = map[string]string{
	"pkg/egressbroker": "the egress proxy (Task 20538): it asks for the credential per request on a connection it " +
		"terminated or a plain-HTTP request it parsed, writes it into the request it sends upstream and nowhere " +
		"else, and scrubs it from every answer it relays to the workload. Since Task 20539 it also works out " +
		"what a credential is presented as — a Digest answer, an AWS SigV4 signature, an OAuth 2.0 access " +
		"token it obtains from the credential's token endpoint and caches in its own memory, a client " +
		"certificate in its own TLS handshake — and hands a refresh token the endpoint rotated to the secret " +
		"broker to seal (RotateRefreshToken); the endpoint's answer never reaches the workload. Since Task " +
		"20540 its SSH relay logs in to an SSH server with an SSH scheme's key, certificate or password in " +
		"its own SSH client (SSHClientAuth) and checks the server against the credential's pin; the workload " +
		"logs in to the relay with nothing, and only the relayed channels reach it. The one " +
		"hand-off it makes is Options.OnPresent, which is given the values as strings for the hub to add to " +
		"the run's output redaction and push scan, both held in the hub process's memory and never written " +
		"into a spec, an environment, a file or a lease",
}

// proxyOnlyNames are the exported names whose use outside pkg/secretbroker
// makes a package a consumer: the accessor, its request and result, the
// parser, and every type that holds part of an opened credential.
var proxyOnlyNames = map[string]bool{
	"ProxyCredential": true, "Injection": true, "InjectionRequest": true,
	"EgressCredential": true, "ParseEgressCredential": true,
	"BasicAuth": true, "BearerAuth": true, "NamedValue": true, "HeaderAuth": true, "QueryAuth": true,
	"CookieAuth": true, "DigestAuth": true, "OAuth2ClientCredentials": true, "OAuth2RefreshToken": true,
	"AWSSigV4Auth": true, "MTLSClientCert": true, "SSHHostPin": true, "SSHPrivateKeyAuth": true,
	"SSHPasswordAuth": true, "SSHCertificateAuth": true,
}

// deliveryTypes are the types that reach an executor, unqualified within
// pkg/secretbroker.
var deliveryTypes = map[string]bool{
	"Material": true, "Lease": true, "Delivery": true, "Mount": true, "File": true,
	"DeliveredFile": true, "placedFile": true, "LeaseBinding": true, "LeaseFileRefresh": true,
}

// deliveryExecutorTypes are pkg/executor's types that carry what a workload
// is given.
var deliveryExecutorTypes = map[string]bool{"SecretFile": true, "SecretBinding": true, "Spec": true}

// brokerNode is one function, or one package-level value, of
// pkg/secretbroker.
type brokerNode struct {
	key  string // "Recv.Name", "Name", or "var:Name"
	name string // what a reference to it is spelled as
	file string
	decl *ast.FuncDecl // nil for a package-level value
	body ast.Node      // the function body, or the value's initializer
}

type brokerFile struct {
	name string
	fset *token.FileSet
	file *ast.File
}

func parseBrokerFiles(t *testing.T) []brokerFile {
	t.Helper()
	dir := filepath.Join(repoRoot(t), secretbrokerDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []brokerFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		out = append(out, brokerFile{name: e.Name(), fset: fset, file: f})
	}
	if len(out) < 50 {
		t.Fatalf("parsed only %d files in %s; the gate is not reading the package", len(out), secretbrokerDir)
	}
	return out
}

// brokerNodes lists every function and package-level value of the package.
func brokerNodes(t *testing.T, files []brokerFile) []brokerNode {
	t.Helper()
	var out []brokerNode
	for _, bf := range files {
		for _, d := range bf.file.Decls {
			switch v := d.(type) {
			case *ast.FuncDecl:
				key := v.Name.Name
				if v.Recv != nil && len(v.Recv.List) > 0 {
					key = recvTypeName(v.Recv.List[0].Type) + "." + key
				}
				out = append(out, brokerNode{key: key, name: v.Name.Name, file: bf.name, decl: v, body: v.Body})
			case *ast.GenDecl:
				if v.Tok != token.VAR {
					continue
				}
				for _, spec := range v.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, n := range vs.Names {
						var init ast.Node
						if i < len(vs.Values) {
							init = vs.Values[i]
						}
						out = append(out, brokerNode{key: "var:" + n.Name, name: n.Name, file: bf.name, body: init})
					}
				}
			}
		}
	}
	if len(out) < 300 {
		t.Fatalf("parsed only %d functions and values in %s", len(out), secretbrokerDir)
	}
	return out
}

func recvTypeName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.StarExpr:
		return recvTypeName(v.X)
	case *ast.Ident:
		return v.Name
	case *ast.IndexExpr:
		return recvTypeName(v.X)
	}
	return "?"
}

func findBrokerNode(t *testing.T, nodes []brokerNode, key string) brokerNode {
	t.Helper()
	for _, n := range nodes {
		if n.key == key {
			return n
		}
	}
	t.Fatalf("%s/%s is gone; this gate guards it and must be updated with it", secretbrokerDir, key)
	return brokerNode{}
}

// enclosing walks a file and calls visit with each node and the key of the
// function or package-level value it sits in ("" for none: an import, a
// type declaration).
func enclosing(f *ast.File, visit func(n ast.Node, where string)) {
	for _, d := range f.Decls {
		switch v := d.(type) {
		case *ast.FuncDecl:
			key := v.Name.Name
			if v.Recv != nil && len(v.Recv.List) > 0 {
				key = recvTypeName(v.Recv.List[0].Type) + "." + key
			}
			if v.Body != nil {
				ast.Inspect(v.Body, func(n ast.Node) bool { visit(n, key); return true })
			}
		case *ast.GenDecl:
			for _, spec := range v.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				where := "package-level"
				if len(vs.Names) > 0 {
					where = "var:" + vs.Names[0].Name
					if v.Tok == token.CONST {
						where = "const:" + vs.Names[0].Name
					}
				}
				for _, val := range vs.Values {
					ast.Inspect(val, func(n ast.Node) bool { visit(n, where); return true })
				}
				if vs.Type != nil {
					ast.Inspect(vs.Type, func(n ast.Node) bool { visit(n, where); return true })
				}
			}
		}
	}
}

// referenceName is the name an identifier or a selector refers to.
func referenceName(n ast.Node) (string, bool) {
	switch v := n.(type) {
	case *ast.Ident:
		return v.Name, true
	case *ast.SelectorExpr:
		return v.Sel.Name, true
	}
	return "", false
}

// isSecretsAAD reports whether an expression mentions the secrets set: the
// constant, or its literal value.
func isSecretsAAD(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.Ident:
			if v.Name == "SetSecrets" {
				found = true
			}
		case *ast.SelectorExpr:
			if v.Sel.Name == "SetSecrets" {
				found = true
			}
		case *ast.BasicLit:
			if v.Kind == token.STRING && strings.Contains(v.Value, "secrets") {
				found = true
			}
		}
		return true
	})
	return found
}

func TestSecretPayloadsOpenOnlyThroughTheChokePoint(t *testing.T) {
	seenChoke := false
	for _, bf := range parseBrokerFiles(t) {
		enclosing(bf.file, func(n ast.Node, where string) {
			if call, ok := n.(*ast.CallExpr); ok && where == "Broker.openSealed" {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "OpenEnvelope" &&
					len(call.Args) > 0 && isSecretsAAD(call.Args[0]) {
					seenChoke = true
				}
			}
			name, ok := referenceName(n)
			if !ok {
				return
			}
			// A sealer may implement a decryptor, but no file that is not one
			// may name the secrets set together with them.
			if name == "SetSecrets" && keyManagementFiles[bf.name] && !strings.HasPrefix(where, "const:") {
				t.Errorf("%s/%s:%s names SetSecrets.\n"+
					"    The key-management files open what they are handed and never a Secret; a secret's\n"+
					"    payload is opened through (*Broker).openSealed.", secretbrokerDir, bf.name, where)
			}
			if !decryptors[name] {
				return
			}
			if keyManagementFiles[bf.name] || (bf.name == "proxyonly.go" && where == "Broker.openSealed") {
				return
			}
			t.Errorf("%s/%s:%s names %s (%s).\n"+
				"    Every secret payload is opened through (*Broker).openSealed, which refuses a\n"+
				"    proxy-only secret (egress_credential) to every use but the egress proxy's. Call\n"+
				"    b.openSealed(s, <use>) with a payloadUse naming what the payload is for.",
				secretbrokerDir, bf.name, where, name, bf.fset.Position(n.Pos()))
		})
	}
	if !seenChoke {
		t.Errorf("found no OpenEnvelope(AADFor(SetSecrets, …)) in (*Broker).openSealed; the choke point moved")
	}

	root := repoRoot(t)
	for _, pf := range goSourceFiles(t, root) {
		rel := filepath.ToSlash(pf.rel)
		if filepath.ToSlash(filepath.Dir(rel)) == secretbrokerDir {
			continue
		}
		enclosing(pf.file, func(n ast.Node, where string) {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return
			}
			switch {
			case sel.Sel.Name == "OpenEnvelope":
				if _, ok := foreignOpeners[rel]; ok {
					return
				}
				t.Errorf("%s:%s names OpenEnvelope (%s).\n"+
					"    Outside pkg/secretbroker a sealed payload is opened only by the stores of other sets\n"+
					"    listed in foreignOpeners; a secret is opened by the broker, through openSealed.",
					rel, where, pf.fset.Position(sel.Pos()))
			case sel.Sel.Name == "SetSecrets":
				if _, ok := foreignSecretsSet[rel]; ok {
					return
				}
				t.Errorf("%s:%s names secretbroker.SetSecrets (%s); only the files in foreignSecretsSet may",
					rel, where, pf.fset.Position(sel.Pos()))
			}
		})
	}
}

func TestTheChokePointAsksBeforeItOpens(t *testing.T) {
	nodes := brokerNodes(t, parseBrokerFiles(t))
	fn := findBrokerNode(t, nodes, "Broker.openSealed")
	if fn.file != "proxyonly.go" {
		t.Errorf("openSealed moved to %s; update this gate's allowlists", fn.file)
	}
	body := fn.decl.Body.List
	if len(body) == 0 {
		t.Fatal("openSealed has no body")
	}
	first, ok := body[0].(*ast.IfStmt)
	asks := false
	if ok && first.Init != nil {
		if as, ok := first.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
			if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "admits" {
					asks = true
				}
			}
		}
	}
	if !asks {
		t.Fatal("openSealed's first statement is not `if err := use.admits(s.Kind); err != nil { … }`.\n" +
			"    The use check has to come before the envelope is opened: a proxy-only secret\n" +
			"    decrypted for a lease and refused afterwards has already been decrypted.")
	}
	returns := false
	ast.Inspect(first.Body, func(n ast.Node) bool {
		if _, ok := n.(*ast.ReturnStmt); ok {
			returns = true
		}
		return true
	})
	if !returns {
		t.Error("openSealed's use check does not return when the use is refused")
	}
	admits := findBrokerNode(t, nodes, "payloadUse.admits")
	mentions := map[string]bool{}
	ast.Inspect(admits.decl.Body, func(n ast.Node) bool {
		if name, ok := referenceName(n); ok {
			mentions[name] = true
		}
		return true
	})
	if !mentions["ProxyOnly"] || !mentions["useProxy"] {
		t.Error("payloadUse.admits no longer compares the kind's ProxyOnly() with useProxy; the choke point checks nothing")
	}
}

func TestOnlyTheProxyAccessorOpensForTheProxy(t *testing.T) {
	allowed := map[string]bool{
		"Broker.ProxyCredential": true, "payloadUse.admits": true, "payloadUse.String": true,
	}
	// useRefreshRotation (Task 20539) is the other use that opens a
	// proxy-only credential: named by (*Broker).RotateRefreshToken, which
	// returns nothing but an error, and by payloadUse's own methods.
	rotationAllowed := map[string]bool{
		"Broker.RotateRefreshToken": true, "payloadUse.admits": true, "payloadUse.String": true,
	}
	foundAccessor, foundRotation := false, false
	for _, bf := range parseBrokerFiles(t) {
		enclosing(bf.file, func(n ast.Node, where string) {
			switch v := n.(type) {
			case *ast.Ident:
				if v.Name == "useRefreshRotation" {
					if rotationAllowed[where] && bf.name == "proxyonly.go" ||
						where == "Broker.RotateRefreshToken" && bf.name == "refreshrotate.go" {
						if where == "Broker.RotateRefreshToken" {
							foundRotation = true
						}
						return
					}
					t.Errorf("%s/%s:%s names useRefreshRotation.\n"+
						"    useRefreshRotation opens a proxy-only credential to replace its refresh token, and only\n"+
						"    (*Broker).RotateRefreshToken may use it: it seals the payload again and returns nothing\n"+
						"    of it.", secretbrokerDir, bf.name, where)
					return
				}
				if v.Name != "useProxy" {
					return
				}
				if allowed[where] && bf.name == "proxyonly.go" || where == "Broker.ProxyCredential" && bf.name == "injection.go" {
					if where == "Broker.ProxyCredential" {
						foundAccessor = true
					}
					return
				}
				t.Errorf("%s/%s:%s names useProxy.\n"+
					"    useProxy opens a proxy-only credential, and only the egress proxy's own accessor,\n"+
					"    (*Broker).ProxyCredential, may use it: it hands the credential to the proxy and to\n"+
					"    nothing that reaches a workload.", secretbrokerDir, bf.name, where)
			case *ast.CallExpr:
				// payloadUse(…) makes a use out of a number — useProxy's among them.
				if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "payloadUse" {
					t.Errorf("%s/%s:%s converts a value to payloadUse; uses are the constants in proxyonly.go",
						secretbrokerDir, bf.name, where)
				}
			}
		})
		// No payloadUse is declared outside proxyonly.go's const block.
		for _, d := range bf.file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || vs.Type == nil {
					continue
				}
				if id, ok := vs.Type.(*ast.Ident); ok && id.Name == "payloadUse" &&
					(bf.name != "proxyonly.go" || gd.Tok != token.CONST) {
					t.Errorf("%s/%s declares %s of type payloadUse; uses are the constants in proxyonly.go",
						secretbrokerDir, bf.name, vs.Names[0].Name)
				}
			}
		}
	}
	if !foundAccessor {
		t.Error("(*Broker).ProxyCredential no longer names useProxy; this gate is checking nothing")
	}
	if !foundRotation {
		t.Error("(*Broker).RotateRefreshToken no longer names useRefreshRotation; this gate is checking nothing")
	}
}

// fieldsMentionDelivery reports whether a field list mentions a type that
// reaches an executor.
func fieldsMentionDelivery(fl *ast.FieldList) bool {
	if fl == nil {
		return false
	}
	for _, f := range fl.List {
		if mentionsDeliveryType(f.Type) {
			return true
		}
	}
	return false
}

// handlesDelivery reports whether a function takes or returns a type that
// reaches an executor: building one, or filling one it was handed.
func handlesDelivery(fd *ast.FuncDecl) bool {
	if fd == nil {
		return false
	}
	if fd.Recv != nil && fieldsMentionDelivery(fd.Recv) {
		return true
	}
	return fieldsMentionDelivery(fd.Type.Params) || fieldsMentionDelivery(fd.Type.Results)
}

func mentionsDeliveryType(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return deliveryTypes[v.Name]
	case *ast.StarExpr:
		return mentionsDeliveryType(v.X)
	case *ast.ArrayType:
		return mentionsDeliveryType(v.Elt)
	case *ast.MapType:
		return mentionsDeliveryType(v.Key) || mentionsDeliveryType(v.Value)
	case *ast.ChanType:
		return mentionsDeliveryType(v.Value)
	case *ast.Ellipsis:
		return mentionsDeliveryType(v.Elt)
	case *ast.SelectorExpr:
		if p, ok := v.X.(*ast.Ident); ok && p.Name == "executor" {
			return deliveryExecutorTypes[v.Sel.Name]
		}
	case *ast.FuncType:
		return fieldsMentionDelivery(v.Params) || fieldsMentionDelivery(v.Results)
	}
	return false
}

// referencedNames are the identifiers a node names, as calls or as values —
// a method value passed along is as much a path as a call.
func referencedNames(n ast.Node) map[string]bool {
	out := map[string]bool{}
	if n == nil {
		return out
	}
	ast.Inspect(n, func(n ast.Node) bool {
		if name, ok := referenceName(n); ok {
			out[name] = true
		}
		return true
	})
	return out
}

func TestNoDeliveryPathReachesTheProxyAccessor(t *testing.T) {
	files := parseBrokerFiles(t)
	nodes := brokerNodes(t, files)
	byName := map[string][]brokerNode{}
	for _, n := range nodes {
		byName[n.name] = append(byName[n.name], n)
	}
	proxy := findBrokerNode(t, nodes, "Broker.ProxyCredential")
	if fieldsMentionDelivery(proxy.decl.Type.Results) {
		t.Fatal("(*Broker).ProxyCredential returns a type that reaches an executor; it hands the credential " +
			"to the egress proxy alone")
	}
	// What it returns may not carry one either.
	checkInjectionFields(t)

	// Every node's callees, resolved by name: a method call resolves to every
	// method of that name, which over-approximates and never misses; a name
	// that is a package-level value resolves to it, so a function kept in a
	// var is followed too.
	edges := map[string]map[string]bool{}
	for _, n := range nodes {
		edges[n.key] = map[string]bool{}
		for name := range referencedNames(n.body) {
			for _, callee := range byName[name] {
				edges[n.key][callee.key] = true
			}
		}
	}
	var delivery []brokerNode
	for _, n := range nodes {
		if handlesDelivery(n.decl) {
			delivery = append(delivery, n)
		}
	}
	for _, must := range []string{"Broker.materialFor", "Broker.LeaseFor", "Lease.Deliver", "Lease.MaterializeAt",
		"ExecutorSecretFiles", "Broker.rederiveMaterial", "Broker.RefreshLeaseFiles", "Broker.envMaterial"} {
		found := false
		for _, n := range delivery {
			if n.key == must {
				found = true
			}
		}
		if !found {
			t.Errorf("%s is not counted as a delivery path; the gate's type list is stale", must)
		}
	}
	if len(delivery) < 40 {
		t.Fatalf("only %d delivery paths found; the gate is not reading what it used to", len(delivery))
	}
	sort.Slice(delivery, func(i, j int) bool { return delivery[i].key < delivery[j].key })
	for _, start := range delivery {
		if path := reach(edges, start.key, proxy.key); path != nil {
			t.Errorf("%s/%s:%s handles what reaches an executor, and reaches (*Broker).ProxyCredential:\n"+
				"    %s\n"+
				"    A proxy-only credential goes to the egress proxy and nowhere else. Nothing that\n"+
				"    builds or fills a Material, a lease, a delivery or a driver's secret file may call it.",
				secretbrokerDir, start.file, start.key, strings.Join(path, " -> "))
		}
	}
}

// reach returns a call path from one node to another, or nil.
func reach(edges map[string]map[string]bool, from, to string) []string {
	prev := map[string]string{from: ""}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == to {
			var path []string
			for n := cur; n != ""; n = prev[n] {
				path = append([]string{n}, path...)
			}
			return path
		}
		next := make([]string, 0, len(edges[cur]))
		for n := range edges[cur] {
			next = append(next, n)
		}
		sort.Strings(next)
		for _, n := range next {
			if _, seen := prev[n]; !seen {
				prev[n] = cur
				queue = append(queue, n)
			}
		}
	}
	return nil
}

// checkInjectionFields fails when the struct ProxyCredential returns carries a
// delivery type: a Material riding along inside the injection would be one.
func checkInjectionFields(t *testing.T) {
	t.Helper()
	path := filepath.Join(repoRoot(t), secretbrokerDir, "injection.go")
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != "Injection" {
			return true
		}
		found = true
		st, ok := ts.Type.(*ast.StructType)
		if !ok {
			t.Errorf("Injection is no longer a struct")
			return false
		}
		for _, field := range st.Fields.List {
			if mentionsDeliveryType(field.Type) {
				t.Errorf("Injection carries a %s, a type that reaches an executor", exprText(field.Type))
			}
		}
		return false
	})
	if !found {
		t.Error("type Injection is gone from injection.go; update this gate")
	}
}

// TestProxyCredentialConsumersAreClassified: a package outside the broker
// that calls ProxyCredential — by name, whatever it imports, so a value of an
// inferred type is caught at the call — or names a type that holds an opened
// credential is a consumer, and every consumer is listed with why.
//
// What it cannot see is a package handed an *Injection by a classified
// consumer and reading it without naming any of these: that hand-off is the
// consumer's, and its entry has to say it never makes one.
func TestProxyCredentialConsumersAreClassified(t *testing.T) {
	root := repoRoot(t)
	used := map[string][]string{}
	for _, pf := range goSourceFiles(t, root) {
		pkgDir := filepath.ToSlash(filepath.Dir(pf.rel))
		if pkgDir == secretbrokerDir {
			continue
		}
		local := secretbrokerImportName(pf.file)
		ast.Inspect(pf.file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && local != "" && id.Name == local && proxyOnlyNames[sel.Sel.Name] {
				used[pkgDir] = append(used[pkgDir], pf.fset.Position(sel.Pos()).String()+" "+sel.Sel.Name)
				return true
			}
			if sel.Sel.Name == "ProxyCredential" {
				used[pkgDir] = append(used[pkgDir], pf.fset.Position(sel.Pos()).String()+" ProxyCredential")
			}
			return true
		})
	}
	for pkg, sites := range used {
		if _, ok := proxyCredentialConsumers[pkg]; ok {
			continue
		}
		t.Errorf("%s holds a proxy-only credential and is not classified:\n    %s\n"+
			"    What ProxyCredential returns is presented upstream by the egress proxy and is never\n"+
			"    written into an executor spec, an environment, a file or a lease. Add the package to\n"+
			"    proxyCredentialConsumers with why that holds for it.",
			pkg, strings.Join(sites, "\n    "))
	}
	for pkg := range proxyCredentialConsumers {
		if len(used[pkg]) == 0 {
			t.Errorf("proxyCredentialConsumers lists %s, which no longer uses a proxy-only credential; remove it", pkg)
		}
	}
}

// secretbrokerImportName is the name a file imports pkg/secretbroker under,
// or "" when it does not.
func secretbrokerImportName(f *ast.File) string {
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) != "github.com/blechschmidt/cloop/pkg/secretbroker" {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return "secretbroker"
	}
	return ""
}
