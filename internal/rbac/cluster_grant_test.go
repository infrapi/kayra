package rbac

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	kuterrors "github.com/infrapi/kut/pkg/errors"
)

// seedClusterBinding writes a cluster group of callerGroup, a cluster role
// of rules and a binding between them, all of metadata.namespace scope:
// a namespace, AllNamespaces or "" (global).
func seedClusterBinding(t *testing.T, repo *Repository, name, scope, callerGroup string, rules ...Rule) {
	t.Helper()
	meta := Metadata{Namespace: scope}
	if err := repo.PutClusterGroup(&Group{Name: name, Metadata: meta, Groups: []string{callerGroup}}); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutClusterRole(&Role{Name: name, Metadata: meta, Rules: rules}); err != nil {
		t.Fatal(err)
	}
	if err := repo.PutClusterRoleBinding(&RoleBinding{Name: name, Metadata: meta, Role: name, Groups: []string{name}}); err != nil {
		t.Fatal(err)
	}
}

// TestCheckClusterGrant covers a namespaced resource an api reserves to
// the cluster (x-infrapi-rbac grant: cluster): the namespace's admin,
// holding "*" in its own roles, is refused it; a cluster binding scoped to
// the namespace, or to every namespace, grants it, and its other rules,
// to a caller who is no member of the namespace, when its rule names the
// api and the resource: a "*" there never covers it.
func TestCheckClusterGrant(t *testing.T) {
	repo := newTestRepo(t)
	// the client: "*" in its namespace's own RBAC
	seedNamespaceRBAC(t, repo, "client", "shop", "*", "*", "*")
	// a provider of shop only, and one of every namespace
	subnets := Rule{Apis: []string{"compute.infrapi.io"}, Resources: []string{"subnets"}, Verbs: []string{"*"}}
	seedClusterBinding(t, repo, "shop-providers", "shop", "provider-shop", subnets)
	seedClusterBinding(t, repo, "all-providers", AllNamespaces, "provider-all", subnets)
	// wildcards in a scoped cluster role: every right but the reserved one
	seedClusterBinding(t, repo, "shop-wild", "shop", "wild-shop", Rule{Apis: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}})
	seedClusterBinding(t, repo, "all-wild", AllNamespaces, "wild-compute", Rule{Apis: []string{"compute.infrapi.io"}, Resources: []string{"*"}, Verbs: []string{"*"}})
	// a global binding grants nothing in a namespace
	seedClusterBinding(t, repo, "platform", "", "platform", Rule{Apis: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}})

	prechecks := Prechecks{
		ClusterGrant: func(api, resource, verb string) bool {
			return api == "compute.infrapi.io" && resource == "subnets" && verb == "create"
		},
		Api: func(string, string) *kuterrors.Error { return nil },
	}
	cases := []struct {
		caller, namespace, resource, verb string
		allowed                           bool
	}{
		{"client", "shop", "subnets", "create", false},
		{"client", "shop", "subnets", "list", true},
		{"client", "shop", "vms", "create", true},
		{"provider-shop", "shop", "subnets", "create", true},
		{"provider-shop", "shop", "subnets", "delete", true},
		{"provider-shop", "shop", "vms", "list", false},
		{"provider-shop", "acme", "subnets", "create", false},
		{"provider-all", "shop", "subnets", "create", true},
		{"provider-all", "acme", "subnets", "create", true},
		{"wild-shop", "shop", "subnets", "create", false},
		{"wild-shop", "shop", "subnets", "list", true},
		{"wild-shop", "shop", "vms", "create", true},
		{"wild-compute", "acme", "subnets", "create", false},
		{"wild-compute", "acme", "subnets", "delete", true},
		{"platform", "shop", "subnets", "create", false},
		{"platform", "shop", "vms", "list", false},
	}
	for _, tc := range cases {
		engine := serve(NewServer(ServerOptions{Repo: repo, Prechecks: prechecks}), fakeAuthGate(tc.caller, tc.caller))
		body, _ := json.Marshal(map[string]string{"namespace": tc.namespace, "api": "compute.infrapi.io", "resource": tc.resource, "verb": tc.verb})
		req := httptest.NewRequest(http.MethodPost, "/apis/"+AuthorizationAPI+"/v1/check", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		var got struct {
			Allowed bool   `json:"allowed"`
			Reason  string `json:"reason"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("%s %s %s in %s: %d %s", tc.caller, tc.verb, tc.resource, tc.namespace, w.Code, w.Body)
		}
		if got.Allowed != tc.allowed {
			t.Errorf("%s %s %s in %s: allowed %v (%s), want %v", tc.caller, tc.verb, tc.resource, tc.namespace, got.Allowed, got.Reason, tc.allowed)
		}
	}
}

// TestScopedToAllNamespaces: a cluster binding of every namespace lets its
// groups manage each namespace's RBAC, as one scoped to it does, and
// counts in what they hold there; never on the cluster scope.
func TestScopedToAllNamespaces(t *testing.T) {
	repo := newTestRepo(t)
	seedClusterBinding(t, repo, "rbac-admins", AllNamespaces, "admins", Rule{Apis: []string{AuthorizationAPI}, Resources: []string{"roles"}, Verbs: []string{"get"}})
	for _, ns := range []string{"shop", "acme"} {
		ok, reason, err := repo.CanManageNamespaceRBAC("u", []string{"admins"}, ns, AuthorizationAPI, "roles", "get")
		if err != nil || !ok {
			t.Errorf("%s: CanManageNamespaceRBAC = %v %q %v, want allowed", ns, ok, reason, err)
		}
		rules, err := repo.NamespaceRules("u", []string{"admins"}, ns)
		if err != nil || !Allows(rules, AuthorizationAPI, "roles", "get") {
			t.Errorf("%s: NamespaceRules = %v %v, want roles get", ns, rules, err)
		}
	}
	if ok, _, _ := repo.AuthorizeCluster("u", []string{"admins"}, AuthorizationAPI, "roles", "get"); ok {
		t.Error("a binding of every namespace granted a cluster-scoped resource")
	}
	if ok, _, _ := repo.Authorize("u", []string{"admins"}, "shop", AuthorizationAPI, "roles", "get"); !ok {
		t.Error("Authorize: a binding of every namespace should grant its rules in shop")
	}
}
