// Package rbac stores and serves the cluster- and namespace-scoped
// groups/roles/rolebindings the spec's "Setup cluster group,role,binding"
// and "Create default rights on namespace side" sections describe.
package rbac

import (
	"github.com/infrapi/kayra/internal/identity"
	"github.com/infrapi/kayra/internal/oidc"
	"github.com/infrapi/kayra/internal/store"
)

// Metadata is the region/platform/namespace scoping carried by every
// group, role, role binding and service account, and its timestamps:
// server-owned, set by store.PutObject on every write, never read from
// a request.
type Metadata struct {
	Namespace string `json:"namespace" yaml:"namespace"`
	Region    string `json:"region" yaml:"region"`
	Platform  string `json:"platform" yaml:"platform"`

	store.Timestamps `yaml:",inline"`
}

// SameScope tells m and o of the same namespace, region and platform,
// whenever either was written.
func (m Metadata) SameScope(o Metadata) bool {
	return m.Namespace == o.Namespace && m.Region == o.Region && m.Platform == o.Platform
}

// Stamps are g's timestamps, for store.PutObject.
func (g *Group) Stamps() *store.Timestamps { return &g.Metadata.Timestamps }

// Stamps are sa's timestamps, for store.PutObject.
func (sa *ServiceAccount) Stamps() *store.Timestamps { return &sa.Metadata.Timestamps }

// Stamps are r's timestamps, for store.PutObject.
func (r *Role) Stamps() *store.Timestamps { return &r.Metadata.Timestamps }

// Stamps are rb's timestamps, for store.PutObject.
func (rb *RoleBinding) Stamps() *store.Timestamps { return &rb.Metadata.Timestamps }

// Group is a named set of external groups and/or directly named users:
// authorization checks a caller's own resolved groups and user id
// directly against these, so there is no separately synced membership
// list. Both are in the already-resolved vocabulary authn/authz
// produces — never raw directory syntax (an LDAP DN, say): Groups
// names real group names exactly as authz.UserInfo resolves them (e.g.
// internal/authz/ldap.go's member_regex extracts "sandbox-sre-sysadmin"
// out of the raw memberOf DN, so that's what goes here, not the DN
// itself), checked against the caller's resolved groups; Users names
// specific people directly by their resolved user id, checked against
// the caller's own resolved user id. Either list alone is enough to
// grant membership — a Group can use one, the other, or both. Each
// entry may be "*" to match anything, same wildcarding Rule's own
// fields use (see MatchesAny).
//
// Deliberately not DNs: a user's effective LDAP group membership
// already accounts for nested groups (a group's own "member" attribute
// lists other group DNs, not user DNs, so it can't be checked directly
// — see groupMatchesCaller) by the time authz resolves it into this
// same vocabulary; re-deriving or re-parsing directory syntax here
// would just duplicate that work and risk disagreeing with it.
//
// Not scoped by authorizations.<name> backend: whichever backend
// actually resolved the caller, their resolved groups/id are checked
// against this same list regardless.
type Group struct {
	Name        string   `json:"name" yaml:"name"`
	Description string   `json:"description" yaml:"description"`
	Metadata    Metadata `json:"metadata" yaml:"metadata"`
	Groups      []string `json:"groups" yaml:"groups"`
	Users       []string `json:"users" yaml:"users"`
	// ServiceAccounts are service accounts of the group's own namespace,
	// by name: a namespace group only, never a cluster one, and never
	// another namespace's (no service account acts outside its own).
	ServiceAccounts []string `json:"serviceaccounts,omitempty" yaml:"serviceaccounts,omitempty"`
	// APIs are registered APIs, by group (compute.infrapi.io): the app
	// behind each, calling with its own identity (system:api:<group>).
	// Exact names, no wildcard. In a namespace group, its rights there;
	// in a cluster group, the cluster RBAC's.
	APIs []string `json:"apis,omitempty" yaml:"apis,omitempty"`
}

// ServiceAccount is a namespace's machine identity:
// system:serviceaccount:<namespace>:<name>. It holds no secret: its
// tokens are requested (its token action) and short-lived, and stop
// working once it is deleted, its UID theirs.
type ServiceAccount struct {
	Name        string   `json:"name" yaml:"name"`
	Description string   `json:"description" yaml:"description"`
	Metadata    Metadata `json:"metadata" yaml:"metadata"`
	// UID is set by Kayra at creation and never changes: a token carries
	// it, so one of a deleted service account is refused even once
	// another is created under the same name.
	UID string `json:"uid" yaml:"uid"`
	// JWKS are its own public keys, {"keys": [...]}: it signs an
	// assertion with its private key for a token (client_credentials,
	// private_key_jwt). None when empty.
	JWKS *oidc.JWKSet `json:"jwks,omitempty" yaml:"jwks,omitempty"`
	// FederatedCredentials trust a platform's identity tokens as it, a CI
	// job's say: client_credentials with that token as the assertion.
	FederatedCredentials []identity.FederatedCredential `json:"federated_credentials,omitempty" yaml:"federated_credentials,omitempty"`
}

// Rule is one RBAC rule: which apis, resources and verbs it grants.
// Apis matches the full API group URN (see Authorize) for any other
// app's own routes — e.g. "compute.infrapi.io", never the bare app
// name "compute" — mirroring how that app is actually reachable
// (/apis/compute.infrapi.io/v1/...). Kayra's own management-plane
// resources are just two fixed API URNs in that same vocabulary —
// rbac.AuthorizationAPI and catalog.CatalogAPI — not a
// separate concept.
type Rule struct {
	Apis      []string `json:"apis" yaml:"apis"`
	Resources []string `json:"resources" yaml:"resources"`
	Verbs     []string `json:"verbs" yaml:"verbs"`
}

// Role is a named set of rules.
type Role struct {
	Name        string   `json:"name" yaml:"name"`
	Description string   `json:"description" yaml:"description"`
	Metadata    Metadata `json:"metadata" yaml:"metadata"`
	Rules       []Rule   `json:"rules" yaml:"rules"`
}

// RoleBinding grants a Role to a set of Groups, at the same
// region/platform/namespace scope.
type RoleBinding struct {
	Name        string   `json:"name" yaml:"name"`
	Description string   `json:"description" yaml:"description"`
	Metadata    Metadata `json:"metadata" yaml:"metadata"`
	Role        string   `json:"role" yaml:"role"`
	Groups      []string `json:"groups" yaml:"groups"`
}
