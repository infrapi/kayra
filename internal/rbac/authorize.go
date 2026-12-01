package rbac

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/infrapi/kayra/internal/identity"
	"github.com/infrapi/kayra/internal/store"
)

// MatchesAny reports whether value is present in list, or list contains
// the wildcard "*".
func MatchesAny(list []string, value string) bool {
	for _, v := range list {
		if v == "*" || v == value {
			return true
		}
	}
	return false
}

// Allows reports whether any rule grants verb on resource for api — the
// rules[] shape: apis/resources/verbs, each wildcardable with "*". api
// is the full API group URN (e.g. "compute.infrapi.io"), never the
// bare app name.
func Allows(rules []Rule, api, resource, verb string) bool {
	for _, r := range rules {
		if MatchesAny(r.Apis, api) && MatchesAny(r.Resources, resource) && MatchesAny(r.Verbs, verb) {
			return true
		}
	}
	return false
}

// AllowsNamed is Allows for a verb only a cluster rolebinding grants
// (x-infrapi-rbac grant: cluster): a rule grants it only when it names
// api and resource exactly; its verbs may be "*". A role of "*" on
// every api, or every resource of api, never grants it.
func AllowsNamed(rules []Rule, api, resource, verb string) bool {
	for _, r := range rules {
		if slices.Contains(r.Apis, api) && slices.Contains(r.Resources, resource) && MatchesAny(r.Verbs, verb) {
			return true
		}
	}
	return false
}

// AuthorizationAPI is the fixed Rule.Apis value Kayra's own RBAC
// management resources are checked against — named by its API group's
// own URN exactly like any other app's (e.g. "compute.infrapi.io"):
// it gates "groups", "roles", "rolebindings" (CanManageNamespaceRBAC),
// mounted under /apis/authorization.infrapi.io/v1/.... Its sibling for
// subscriptions, catalog.CatalogAPI, lives with the routes it
// gates in internal/catalog. A role that needs both grants a rule per
// api.
//
// "infrapi.io" is a placeholder, not a hardcoded domain: SetAPIDomain
// rebuilds it from a deployment's own domain (config.AppConfig.APIDomain)
// — call it once, before any route is registered or any stored Rule is
// compared against it, since every mount path and every authored
// Role.Rules entry must agree on the same URN.
var AuthorizationAPI = "authorization.infrapi.io"

// SetAPIDomain rebuilds AuthorizationAPI as "authorization.<domain>".
func SetAPIDomain(domain string) {
	AuthorizationAPI = "authorization." + domain
	catalogAPI = "catalog." + domain
}

// CanManageNamespaceRBAC reports whether a caller identified by userID
// and holding callerGroups (their resolved groups from authn, e.g. the
// "groups" field of /oauth2/userinfo) is granted verb on resource (one
// of "groups", "roles", "rolebindings") for namespace, via Kayra's own
// stored cluster RBAC: either one of callerGroups must be listed in a
// cluster Group's own Groups, or userID must be listed in its Users
// (either list alone is enough), and that Group must be bound by a
// cluster RoleBinding scoped to namespace (or to every namespace,
// AllNamespaces), to a cluster Role whose
// rules grant api + verb on resource — api is always AuthorizationAPI
// for this package's own routes (AuthorizeNamespaceRBAC), but is a parameter
// here rather than hardcoded so this stays the one generic check both
// internal/rbac's own namespace routes and internal/catalog's
// Subscription routes share, just against different APIs.
//
// The group half is deliberately matched against the caller's own
// already-resolved groups, not a synced member list: real LDAP
// directories nest groups inside groups (a group's "member" attribute
// listing other group DNs, not user DNs), so a flat member-list sync
// can never contain the calling user no matter how often it's
// refreshed, whereas the groups authn resolved for this caller at login
// time (via memberOf, see internal/authz/ldap.go) already reflect that
// full nested membership — see Group for why this package matches
// against those resolved names directly rather than re-deriving
// directory membership itself. The Users half sidesteps
// group membership altogether, for access that doesn't warrant (or
// can't wait for) a directory group of its own.
//
// Only metadata.namespace is matched: an HTTP request carries no
// region/platform of its own to compare against, and a binding's role and
// groups are already required to share its exact metadata at creation
// time (see validateClusterRoleBinding), so this is not a partial check.
//
// reason explains a false result; it is empty when allowed is true.
func (r *Repository) CanManageNamespaceRBAC(userID string, callerGroups []string, namespace, api, resource, verb string) (allowed bool, reason string, err error) {
	if identity.IsServiceAccount(userID) {
		return false, "a service account manages no RBAC, not even its own namespace's", nil
	}
	memberGroups, err := r.clusterGroupsMatching(userID, callerGroups)
	if err != nil {
		return false, "", err
	}
	if len(memberGroups) == 0 {
		return false, "neither your user id nor any of your groups match any cluster group's members", nil
	}

	bindings, err := r.ListClusterRoleBindings()
	if err != nil {
		return false, "", err
	}

	var scopedToNamespace, scopedAndMatchedGroup bool
	for _, rb := range bindings {
		if !scopedTo(rb.Metadata.Namespace, namespace) {
			continue
		}
		scopedToNamespace = true

		if !groupsIntersect(rb.Groups, memberGroups) {
			continue
		}
		scopedAndMatchedGroup = true

		role, err := r.GetClusterRole(rb.Role)
		if err != nil {
			if err == store.ErrNotFound {
				continue
			}
			return false, "", err
		}

		if Allows(role.Rules, api, resource, verb) {
			return true, "", nil
		}
	}

	switch {
	case !scopedToNamespace:
		return false, "no cluster rolebinding is scoped to this namespace, or to every namespace", nil
	case !scopedAndMatchedGroup:
		return false, "a cluster rolebinding exists for this namespace, but none of its groups match your groups", nil
	default:
		return false, "your cluster role does not grant this action", nil
	}
}

// clusterGroupsMatching returns the names of every cluster Group with at
// least one configured source matched by userID or callerGroups: a
// match means one of callerGroups is listed in its own Groups, or
// userID is listed in its Users.
func (r *Repository) clusterGroupsMatching(userID string, callerGroups []string) ([]string, error) {
	if identity.IsServiceAccount(userID) {
		return nil, nil // no cluster group ever counts a service account
	}
	groups, err := r.ListClusterGroups()
	if err != nil {
		return nil, err
	}

	var names []string
	for _, g := range groups {
		if groupMatchesCaller(g, userID, callerGroups) {
			names = append(names, g.Name)
		}
	}
	return names, nil
}

// Authorize reports whether a caller identified by userID and holding
// callerGroups is granted verb on resource for api, within namespace,
// via that namespace's own Group/Role/RoleBinding objects
// (the Server's namespace groups/roles/rolebindings) — the check
// infrapi/kut's auth package calls over HTTP so any app built on top of
// it can authorize a request without storing or evaluating RBAC rules
// itself. api is that app's own full API group URN (e.g.
// "compute.infrapi.io"), matching how it's actually reachable
// (/apis/compute.infrapi.io/v1/...), never the bare app name. Either
// one of callerGroups must be listed in the Groups of one of
// namespace's own Group objects, or userID must be listed in its Users,
// and that Group must be bound by one of namespace's own RoleBindings,
// to a Role whose rules grant api + verb on resource.
//
// This is deliberately a different data set from CanManageNamespaceRBAC's
// cluster-scoped Group/Role/RoleBinding: those bootstrap who may manage a
// namespace's own RBAC objects in the first place; these are the objects
// a namespace's own admins (once CanManageNamespaceRBAC lets them in)
// create to grant everyone else actual access to that namespace's APIs.
//
// reason explains a false result; it is empty when allowed is true.
//
// A cluster binding scoped to namespace, or to every namespace, grants
// its cluster role's rules there too (ScopedClusterRules), member or not.
func (r *Repository) Authorize(userID string, callerGroups []string, namespace, api, resource, verb string) (allowed bool, reason string, err error) {
	cluster, err := r.ScopedClusterRules(userID, callerGroups, namespace)
	if err != nil {
		return false, "", err
	}
	if Allows(cluster, api, resource, verb) {
		return true, "", nil
	}
	memberGroups, reason, err := r.NamespaceMembership(namespace, userID, callerGroups)
	if err != nil || reason != "" {
		return false, reason, err
	}
	return r.AuthorizeMember(namespace, memberGroups, api, resource, verb)
}

// NamespaceMembership is step 2 of every /check decision (see
// Server.Check): the names of namespace's own Groups that
// count the caller as a member (see groupMatchesCaller). reason is set,
// and memberGroups empty, when there are none.
func (r *Repository) NamespaceMembership(namespace, userID string, callerGroups []string) (memberGroups []string, reason string, err error) {
	memberGroups, err = r.namespaceGroupsMatching(namespace, userID, callerGroups)
	if err != nil {
		return nil, "", err
	}
	if len(memberGroups) == 0 {
		return nil, fmt.Sprintf("you are not a member of namespace %q: neither your user id nor any of your groups is listed in any of its groups", namespace), nil
	}
	return memberGroups, "", nil
}

// MemberNamespaces are the namespaces the caller is in, whatever their
// roles there: one of the namespace's own groups names them or one of
// their resolved groups (the ones member_regex kept), or a cluster group
// scoped to it does, its admins'. Two reads of the store, whatever the
// number of namespaces: the cluster groups, and every namespace group.
func (r *Repository) MemberNamespaces(userID string, callerGroups []string) (map[string]bool, error) {
	out, err := r.scopedNamespaces(userID, callerGroups)
	if err != nil {
		return nil, err
	}
	prefix := r.keys.NamespacesPrefix()
	entries, err := r.store.List(prefix)
	if err != nil {
		return nil, fmt.Errorf("rbac: scan namespace groups: %w", err)
	}
	for key, data := range entries {
		// <prefix>/namespaces/<ns>/groups/<name>/config
		parts := strings.Split(strings.TrimPrefix(key, prefix), "/")
		if len(parts) != 4 || parts[1] != "groups" || parts[3] != "config" || out[parts[0]] {
			continue
		}
		var g Group
		if err := json.Unmarshal(data, &g); err != nil {
			return nil, fmt.Errorf("rbac: unmarshal namespace group %s: %w", key, err)
		}
		if groupMatchesCaller(g, userID, callerGroups) {
			out[parts[0]] = true
		}
	}
	return out, nil
}

// IsNamespaceMember tells whether the caller is in namespace, as
// MemberNamespaces counts it.
func (r *Repository) IsNamespaceMember(namespace, userID string, callerGroups []string) (bool, error) {
	scoped, err := r.scopedNamespaces(userID, callerGroups)
	if err != nil || scoped[namespace] {
		return scoped[namespace], err
	}
	groups, err := r.namespaceGroupsMatching(namespace, userID, callerGroups)
	return len(groups) > 0, err
}

// scopedNamespaces are the namespaces a cluster group scoped to them
// counts the caller in.
func (r *Repository) scopedNamespaces(userID string, callerGroups []string) (map[string]bool, error) {
	if identity.IsServiceAccount(userID) {
		return map[string]bool{}, nil
	}
	clusterGroups, err := r.ListClusterGroups()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, g := range clusterGroups {
		if g.Metadata.Namespace != "" && groupMatchesCaller(g, userID, callerGroups) {
			out[g.Metadata.Namespace] = true
		}
	}
	return out, nil
}

// AuthorizeMember is steps 6–7 of every /check decision, for a caller
// NamespaceMembership already resolved to memberGroups: a role bound to
// one of them must grant api at all (6), then verb on resource (7).
// Telling the two apart gives the caller the reason that actually
// applies: "you have no access to this api" and "you have access to
// this api, just not to this" call for different fixes.
func (r *Repository) AuthorizeMember(namespace string, memberGroups []string, api, resource, verb string) (allowed bool, reason string, err error) {
	bindings, err := r.ListNamespaceRoleBindings(namespace)
	if err != nil {
		return false, "", err
	}

	var matchedBinding, apiGranted bool
	for _, rb := range bindings {
		if !groupsIntersect(rb.Groups, memberGroups) {
			continue
		}
		matchedBinding = true

		role, err := r.GetNamespaceRole(namespace, rb.Role)
		if err != nil {
			if err == store.ErrNotFound {
				continue
			}
			return false, "", err
		}

		if Allows(role.Rules, api, resource, verb) {
			return true, "", nil
		}
		if grantsApi(role.Rules, api) {
			apiGranted = true
		}
	}

	switch {
	case !matchedBinding:
		return false, fmt.Sprintf("none of namespace %q's rolebindings bind your groups (%s), so no role grants you api %q", namespace, strings.Join(memberGroups, ", "), api), nil
	case !apiGranted:
		return false, fmt.Sprintf("no role bound to your groups in namespace %q grants api %q", namespace, api), nil
	default:
		return false, fmt.Sprintf("your roles in namespace %q grant api %q, but not %q on %q", namespace, api, verb, resource), nil
	}
}

// grantsApi reports whether any rule covers api at all, whatever its
// resources and verbs.
func grantsApi(rules []Rule, api string) bool {
	for _, r := range rules {
		if MatchesAny(r.Apis, api) {
			return true
		}
	}
	return false
}

// namespaceGroupsMatching is clusterGroupsMatching's namespace-scoped
// twin: the names of every namespace Group with at least one configured
// source matched by userID or callerGroups.
func (r *Repository) namespaceGroupsMatching(namespace, userID string, callerGroups []string) ([]string, error) {
	groups, err := r.ListNamespaceGroups(namespace)
	if err != nil {
		return nil, err
	}

	var names []string
	for _, g := range groups {
		if groupMatchesCaller(g, userID, callerGroups) {
			names = append(names, g.Name)
		}
	}
	return names, nil
}

// groupMatchesCaller reports whether g counts the caller as a member:
// one of callerGroups is listed in g.Groups, or userID is listed in
// g.Users (both exact matches, wildcardable with "*" — see MatchesAny).
// Either list, on its own, is enough.
//
// A service account is matched by a group of its own namespace only, by
// name in ServiceAccounts or through its namespace's service accounts'
// group in Groups, exactly: never by a wildcard, nor by any other
// namespace's group or a cluster one (clusterGroupsMatching, ClusterRules
// and scopedNamespaces skip it before ever calling this).
//
// An API is matched by a group naming it in APIs, exactly, cluster or
// namespace group. No other of Kayra's own identities is ever matched.
func groupMatchesCaller(g Group, userID string, callerGroups []string) bool {
	if ns, name, ok := identity.ParseServiceAccount(userID); ok {
		if g.Metadata.Namespace != ns {
			return false
		}
		return slices.Contains(g.ServiceAccounts, name) || slices.Contains(g.Groups, identity.NamespaceServiceAccounts(ns))
	}
	if api, ok := identity.ParseAPI(userID); ok {
		return slices.Contains(g.APIs, api)
	}
	if identity.IsReserved(userID) {
		return false
	}
	for _, cg := range callerGroups {
		if cg != "" && MatchesAny(g.Groups, cg) {
			return true
		}
	}
	return userID != "" && MatchesAny(g.Users, userID)
}

func groupsIntersect(a, b []string) bool {
	set := make(map[string]struct{}, len(b))
	for _, v := range b {
		set[v] = struct{}{}
	}
	for _, v := range a {
		if _, ok := set[v]; ok {
			return true
		}
	}
	return false
}
