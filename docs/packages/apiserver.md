---
title: apiserver
description: The wiring layer that imports every other package and builds the gin engine kayra serve runs.
weight: 10
---

# apiserver

```go
import "github.com/infrapi/kayra/internal/apiserver"
```

The one thin wiring/transport layer that imports every other package and
builds the single gin engine `kayra serve` runs — so `main` only has to
call `Build` once.

```go
engine, err := apiserver.Build(appCfg, cfg)
// appCfg: *libconfig.AppConfig (infrapi/kut's INFRAPI_APP_* config)
// cfg:    *config.Config        (Kayra's own YAML config)
```

In order:

1. `gin.EnableJsonDecoderDisallowUnknownFields()` — posting a
   `Role`-shaped body to a `Group` endpoint (or any mismatched resource)
   fails loudly instead of silently dropping fields it doesn't have.
2. Opens the [store](store.md) from `cfg.ActiveDatabase()`.
3. Builds the [oidc.Manager](oidc.md#manager), one
   [authz.Cached](authz.md#cached) per `authorizations.<name>`, and the
   [PAT keypair](crypto.md#pat-keypair).
4. Builds [`middleware.Authenticator`](middleware.md#authenticator), and the
   built-in sysadmin binding from `cfg.Sysadmin.Groups` (falling back to
   `middleware.SysadminGroupFor(appCfg.AppPlatform)` when left empty).
5. Mounts, via [`infrapi/kut`'s `pkg/server`](https://infrapi.io/products/kut/docs/packages/server/):
   Kayra's [contracts](../development.md#contracts) (`api.SetDomain`, then
   `server.WithOpenAPI(api.Served()...)`: every request to them checked
   first), and its own endpoints under each of Kayra's groups (`Roots()`:
   system, the primary, then catalog, authorization and events), `/apis/<group>/v1/-/healthz`,
   `-/readyz`, `-/metrics`, `-/metadata`, `-/openapi.json` and `-/docs`, each
   about its group's routes and open without a token, `oidc`'s own routes, `GET`/`POST
   /oauth2/userinfo` (both, per OIDC Core §5.3.1: GET MUST be supported,
   POST MAY be — most real providers accept either),
   the [authorization server](../architecture/auth/oauth2-server.md)'s routes
   when `oauth2.enabled`, then the four groups' generated routes, each
   `Register` behind `httpapi.WithRequest` and the authenticator:
   [system](system.md)'s, the [catalog](../architecture/overview.md#catalog)'s
   (`catalog.NewServer`), [rbac](rbac.md)'s (`rbac.NewServer`, its
   `/check` prechecks and personal access tokens) and [events](events.md)'
   (`events.NewServer`); last `GET /apis`, the discovery. Each method
   decides on its caller itself: the cluster RBAC
   ([`rbac.AuthorizeClusterRequest`](rbac.md#authorizeclusterrequest), the
   built-in sysadmin binding first) or the namespace's.

[`catalog.Reconciler`](../architecture/subscriptions.md#reconciler) deliberately
does **not** run here: it's its own `kayra reconciler` process (see
[the CLI reference](../cli.md#reconciler)), not a goroutine mixed into the API
server.
