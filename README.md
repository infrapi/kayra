# Kayra

Authentication, namespace creation and IAM policy service, built on
[`infrapi/lib`](https://github.com/infrapi/lib).

Three resources — cluster-wide **API registrations**,
**namespaces**, and the **subscriptions** linking them — sit behind the
same bearer-auth and cluster-RBAC model every other endpoint uses, with
a separate `kayra reconciler` process turning disabled records active.

New here? Start with the [quickstart](docs/getting-started.md) — install,
run, bootstrap a token, and create a namespace end to end with `infrapi-cli`.

## Why "Kayra"

In Altai Turkic mythology, Kayra Han, son of Tengri, rose from the
primordial waters, shaped the land and gave each of his sons a realm to
govern. Kayra does the same here: it creates namespaces, decides who
rules what through RBAC, and leaves each API to the team that owns it.

## The binary, and its client

- **`kayra`** (`cmd/kayra`) — the server: `serve`, `reconciler`,
  `cache clean`, `token mint`. Reads `kayra.yaml` directly; not
  something a plain end user runs.
- **[`infrapi-cli`](https://github.com/infrapi/cli)**, in its own
  repository — the portable client an end user logs in with. Never reads
  `kayra.yaml` or any local config: it only talks to Kayra's API.

One YAML file configures the server — `app:` (infrapi/lib's shared
`INFRAPI_APP_*` bootstrap config), plus the database backend,
authentication providers and authorization backends. See
[`examples/kayra.yaml`](examples/kayra.yaml) for a fully commented
copy, and [config](docs/packages/config.md) for the full reference.

## Core concepts

- **RBAC** — `Group`/`Role`/`RoleBinding`, cluster- and
  namespace-scoped, gated by real resolved directory groups (never a
  synced membership list). See
  [RBAC & auth](docs/architecture/auth/rbac-and-auth.md).
- **ApiRegistration** — declares that an API group exists and who owns
  it (e.g. "compute.infrapi.io", its long name and id); Kayra never implements the API itself. See
  [API registrations](docs/architecture/api-registrations.md).
- **Namespace** — Kayra's unit of isolation, its APIs' resources, RBAC and
  subscriptions. A tenant owns one or several: see
  [Namespaces](docs/architecture/namespaces.md) and
  [Multi-tenancy](docs/architecture/multi-tenancy.md).
- **Subscription** — links a namespace to an API registration by name; only
  `kayra reconciler` (a separate process, see
  [Subscriptions & reconciliation](docs/architecture/subscriptions.md))
  ever flips it active.

## Documentation

The full docs live in [`docs/`](docs/index.md): a "where to start" table,
the [architecture](docs/architecture/overview.md) pages, the
[CLI reference](docs/cli.md), one page per [`internal/*` package](docs/index.md#packages)
(package-by-domain: each owns its own types, storage and HTTP handlers),
and [development](docs/development.md) notes.

## License

Apache 2.0, see [LICENSE](LICENSE).
