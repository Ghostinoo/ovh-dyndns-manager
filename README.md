# ovh-dyndns-manager

`dynhost` is a small Go CLI and Docker service that keeps OVH DNS records in
sync with the host's public IPv4 and IPv6 addresses. It detects addresses from
multiple configurable HTTPS services, accepts an address only after consensus,
and updates records through the **OVH DynHost endpoint** (a DynDNS-compatible
HTTP endpoint), not the OVH REST API.

The binary is statically linked and runs from a `FROM scratch` image as a
non-root user. Configuration lives in one YAML file that Compose can mount with
`configs`; DynHost credentials are read from files such as Docker secrets.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start with Docker Compose](#quick-start-with-docker-compose)
- [OVH DynHost setup](#ovh-dynhost-setup)
- [CLI reference](#cli-reference)
- [Configuration reference](#configuration-reference)
- [DynHost responses and error handling](#dynhost-responses-and-error-handling)
- [Docker image](#docker-image)
- [GitHub Actions and GHCR](#github-actions-and-ghcr)
- [Local development and tests](#local-development-and-tests)
- [Project layout](#project-layout)
- [Security notes and limitations](#security-notes-and-limitations)

## Features

- IPv4 and IPv6 detection run concurrently and independently.
- Every configured IPv4/IPv6 detection service is queried concurrently.
- Consensus requires at least `consensus_threshold` distinct services to return
  the same address; failed, malformed, and wrong-family responses are ignored.
- A single YAML file holds application settings and the subdomain list. Unknown
  fields and credential-like keys are rejected.
- DynHost updates use HTTP Basic Auth with credentials read from files. The
  username and password are never logged or accepted in YAML or environment
  variables.
- Each subdomain can be limited to IPv4, IPv6, or both.
- DynHost requests use bounded response bodies, per-attempt timeouts, and
  bounded exponential backoff for transient failures.
- `SIGINT` and `SIGTERM` trigger a graceful shutdown.
- Structured logs (`log/slog` text format) go to stdout only.
- The image is `FROM scratch`, runs as UID/GID `65534:65534`, and contains the
  binary plus a CA certificate bundle.
- Every push to `main` runs the tests and publishes a multi-architecture image
  to GHCR with `:latest` and a full commit SHA tag.

## How it works

On startup the binary loads the YAML configuration, then reads both DynHost
secret files (default `/run/secrets/ovh_dynhost_username` and
`/run/secrets/ovh_dynhost_password`). An update cycle then works like this:

1. Determine which address families any configured subdomain needs.
2. If a needed family has no detection services configured, log a warning and
   skip that family for the cycle. Other families continue.
3. Query all services for each needed family concurrently. Each HTTP request has
   its own `timeout`; at most 1 KiB of each response is read.
4. Extract an address for the requested family from each response (plain text,
   JSON, or text containing an address) and count votes by distinct service.
5. Accept an address only when it has the highest vote count, that count is at
   least `consensus_threshold`, and no other address ties with it. Otherwise log
   a warning with every service's result and skip updates for that family.
6. For each subdomain, in configuration order and IPv4-before-IPv6 order, make
   one DynHost call per allowed family that has an accepted address. A subdomain
   with both families gets two separate calls.
7. Log each outcome and a cycle summary.

IPv4 and IPv6 detection do not depend on each other: a failed IPv6 lookup or
missing IPv6 services never blocks IPv4 updates, and vice versa.

DynHost has no read API, so no existing record is queried. The binary also does
not cache the last accepted address: every cycle with consensus calls DynHost
for each relevant subdomain/family, and `nochg` is treated as success.

Without `--once`, the first cycle runs immediately and later cycles run from a
ticker at `interval`. Cycles never overlap. If the process is stopped during a
cycle, in-flight HTTP requests are canceled through the signal context.

## Quick start with Docker Compose

Prerequisites: a host with Docker Engine and Docker Compose v2, an OVH DNS zone
with DynHost enabled, and a DynHost username/password associated with the
hostnames you want to update.

1. Create the configuration file and edit the hostnames and services:

   ```sh
   cp config.example.yml config.yml
   ```

2. Create the two secret files. They must exist and must not be empty.

   ```sh
   mkdir -p secrets
   printf '%s' '<dynhost-username>' > secrets/ovh_dynhost_username
   printf '%s' '<dynhost-password>' > secrets/ovh_dynhost_password
   sudo chgrp 65534 secrets/ovh_dynhost_username secrets/ovh_dynhost_password
   chmod 640 secrets/ovh_dynhost_username secrets/ovh_dynhost_password
   ```

   Trailing whitespace and newlines are trimmed when the files are read. The
   files are ignored by Git; never put credentials in `config.yml`.
   The container runs as UID/GID `65534:65534`, and standalone Compose
   bind-mounts secret files instead of copying them with new permissions. The
   `chgrp 65534` + `chmod 640` pair lets the container read the files through
   group `65534` while you keep ownership and write access. A stricter
   alternative is `sudo chown 65534:65534` followed by `sudo chmod 600`;
   `chmod 644` also works but exposes the files to every host user.

3. The example already points at the image published from
   `Ghostinoo/ovh-dyndns-manager`:

   ```yaml
   image: ghcr.io/ghostinoo/ovh-dyndns-manager:latest
   ```

   If you publish this checkout under a different GitHub owner or repository
   name, update that line to the image printed by the workflow
   (`ghcr.io/<lowercase-owner>/<lowercase-repo>:latest`).

4. Start the service and follow its logs:

   ```sh
   docker compose up -d
   docker compose logs -f dynhost
   ```

   If the GHCR package is private, log in first with a token that has
   `read:packages` (for example `docker login ghcr.io`), or make the package
   public in the repository's package settings.

The example [`docker-compose.yml`](docker-compose.yml) mounts `./config.yml`
through Compose `configs` at `/config/config.yml`, and mounts the two secret
files through Compose `secrets` at `/run/secrets/ovh_dynhost_username` and
`/run/secrets/ovh_dynhost_password`. No credentials are passed in environment
variables. The service runs with a read-only root filesystem, all capabilities
dropped, and `no-new-privileges`.

To run one cycle in the foreground instead:

```sh
docker compose run --rm dynhost --once
```

To use a locally built image, either build it with the name in the Compose file
or change the `image:` line:

```sh
docker build -t ovh-dyndns-manager:local .
# then set: image: ovh-dyndns-manager:local
```

## OVH DynHost setup

In the OVH control panel, create or locate the DynHost credentials and associate
every hostname you configure under `subdomains` with that DynHost username.
Use those credentials for the two secret files. The DNS zone must be managed by
OVH; a hostname that is not associated with the DynHost credentials receives
`nohost`.

The updater builds this request for each subdomain/family pair:

```http
GET <dynhost.endpoint>?system=dyndns&hostname=<fqdn>&myip=<address>
Authorization: Basic <base64(username:password)>
```

Query values are URL-encoded. The default endpoint is
`https://dns.eu.ovhapis.com/nic/update`, as documented in the
[OVHcloud DynHost guide](https://docs.ovhcloud.com/en/guides/web-cloud/domains/dns-dynhost).
Do not use the legacy `https://www.ovh.com/nic/update` address: OVH moved the
DynHost API, and the legacy address can reject otherwise valid credentials with
HTTP 401. No OVH application key, consumer key, REST API client, or `go-ovh`
dependency is used.

## CLI reference

`dynhost` has flags only; it has no subcommands. In particular, there are no
commands for adding, removing, or listing subdomains. Edit the YAML file
instead.

```text
Usage: dynhost [flags]

Flags:
  --config <path>                    YAML configuration file (default "/config/config.yml")
  --dynhost-username-file <path>     File containing the DynHost username
                                     (default "/run/secrets/ovh_dynhost_username")
  --dynhost-password-file <path>     File containing the DynHost password
                                     (default "/run/secrets/ovh_dynhost_password")
  --once                             Run exactly one update cycle and exit
  --log-level <level>                Override log_level: debug, info, warn, or error
  --version                          Print version and exit
  --help                             Print this help and exit
```

`--version` and `--help` do not load configuration or secrets. Both single-dash
and double-dash spellings are accepted by Go's `flag` package, but the
double-dash forms above are the documented interface. Positional arguments are
rejected.

Exit status:

| Code | Meaning |
| --- | --- |
| `0` | `--once` cycle completed without update failures, or clean shutdown after `SIGINT`/`SIGTERM`. In `--once`, detection failures, missing services, or missing consensus are warnings and skip updates, so they still return `0`. |
| `1` | Configuration or secret error, one or more failed DynHost updates in `--once`, or a fatal authentication (`badauth`/HTTP 401) or `abuse` failure. |
| `2` | Invalid command-line usage or an invalid `--log-level` override. |

Behavior by mode:

- **`--once`**: performs exactly one cycle. A `badauth`/HTTP 401 authentication
  failure or an `abuse` response stops the cycle immediately; `nohost`,
  transient, and unexpected failures are recorded and the remaining hosts are
  still attempted, but the process exits `1` because updates failed.
- **Default daemon mode**: runs a cycle immediately, then once per `interval`.
  `badauth`/HTTP 401 authentication failures and `abuse` stop the updater with
  exit `1` rather than hammering the endpoint. `nohost`, transient, and
  unexpected update failures are logged and the loop continues with the next
  interval. With the example Compose restart policy (`on-failure:5`), Docker
  retries a failing container at most five times and then stops; fix the
  secret/config and recreate the service.
- **Signals**: `SIGINT` and `SIGTERM` cancel the context, close/cancel in-flight
  requests, and exit cleanly.

## Configuration reference

The file is strict YAML. Unknown fields, duplicate keys, multiple YAML
documents, and embedded credentials are errors. See
[`config.example.yml`](config.example.yml) for a complete example:

```yaml
interval: 5m
timeout: 5s
consensus_threshold: 2
log_level: info

dynhost:
  endpoint: https://dns.eu.ovhapis.com/nic/update

ipv4_services:
  - https://api.ipify.org
  - https://ifconfig.me/ip
  - https://icanhazip.com

ipv6_services:
  - https://api6.ipify.org
  - https://ifconfig.co/ip

subdomains:
  - hostname: home.example.com
    families: [ipv4, ipv6]
  - hostname: vpn.example.com
    families: [ipv4]
  - hostname: v6only.example.com
    families: [ipv6]
```

| Key | Default | Rules |
| --- | --- | --- |
| `interval` | `5m` | Go duration string, greater than zero. Used by the daemon ticker; still required to be valid in `--once` mode. |
| `timeout` | `5s` | Go duration string, greater than zero. Per-request timeout for each IP detection service. |
| `consensus_threshold` | `2` | Integer, at least `1`. Minimum number of distinct services that must return the same address. |
| `log_level` | `info` | One of `debug`, `info`, `warn`, `error` (case-insensitive; stored lowercase). `--log-level` overrides it. |
| `dynhost.endpoint` | `https://dns.eu.ovhapis.com/nic/update` | Absolute `http` or `https` URL with a host and no embedded credentials. Use OVH's documented DynHost endpoint; the legacy `https://www.ovh.com/nic/update` address has been reported to return HTTP 401 for valid credentials. HTTPS is strongly recommended; use HTTP only with a trusted local/test endpoint because Basic Auth credentials are sent with every request. |
| `ipv4_services` | empty | List of absolute HTTPS URLs, no embedded credentials, no duplicates. Empty means IPv4 detection is skipped. |
| `ipv6_services` | empty | Same as `ipv4_services`, for IPv6. |
| `subdomains` | required | Non-empty list of objects. Duplicate hostnames (after normalization) are rejected. |
| `subdomains[].hostname` | required | Full lowercase FQDN such as `home.example.com`: at least two labels, labels of 1-63 characters using lowercase ASCII letters, digits, and hyphens, no leading/trailing hyphen, total length at most 253, final label must contain a letter. No scheme, wildcard, whitespace, or underscore. One optional trailing dot is accepted and removed. |
| `subdomains[].families` | `[ipv4, ipv6]` | If present, a non-empty list containing `ipv4` and/or `ipv6`, without duplicates. If omitted, both families are enabled. |

Family behavior:

- A family is detected only if at least one subdomain allows it and its service
  list is non-empty.
- If a subdomain allows a family whose service list is empty, the updater logs a
  warning naming the family and subdomains and skips that family. Updates for
  the other family continue.
- `families: [ipv4]` means A-record updates only; `families: [ipv6]` means AAAA
  updates only. IPv6 unavailability, lack of consensus, or absence of services
  therefore never blocks IPv4 updates.
- An explicitly empty `families: []` is a validation error; omit the key to
  enable both families.

Credential rejection:

Configuration must not contain credentials. Any mapping key named `username`,
`user`, `password`, `passwd`, `pass`, `credentials`, `credential`, `secret`,
`secrets`, `token`, `api_key`, `apikey`, `application_key`, `consumer_key`,
`auth`, or `authorization` is rejected anywhere in the YAML (case-insensitive,
with `-` treated like `_`). Error messages name the offending key, not its
value. Put credentials only in the files selected by the two secret-file flags.

IP detection and consensus details:

- Services are queried concurrently. A slow or failing service is bounded by
  `timeout` and cannot block the other services or the other family.
- At most 1 KiB of each response is read.
- A response can be a bare address, JSON such as `{"ip":"203.0.113.5"}`, or
  text containing an address. Whitespace is trimmed; the whole body is tried
  first, then the first valid token of the requested family. Addresses of the
  wrong family and malformed responses are ignored for that service.
- Votes are counted per distinct service URL. The highest vote count must be at
  least `consensus_threshold` and must belong to exactly one address. A tie is
  not accepted, even if the tied count meets the threshold.
- IPv4-mapped IPv6 literals are not accepted as IPv6 detection results.
- On failure to reach consensus, the warning log includes the family, vote
  count, threshold, reason, and each service's result or error.

## DynHost responses and error handling

For successful HTTP responses, the first token of the first response line
determines the outcome. Matching is case-insensitive and at most 1 KiB of the
response body is read. OVH instead reports rejected credentials as an HTTP 401
with a JSON body, which is handled directly as an authentication failure.

| Response | Meaning | Client behavior | Daemon behavior | `--once` exit |
| --- | --- | --- | --- | --- |
| `good` | Address updated | Success, no retry | Continue | `0` if nothing else failed |
| `nochg` | Address already current | Success, no retry | Continue | `0` if nothing else failed |
| `badauth` or HTTP 401 Unauthorized | Bad DynHost username/password, or the legacy/wrong endpoint | Authentication failure, no retry | Clear error, stop updater with exit `1` | `1` |
| `nohost` | Hostname not associated with the DynHost credentials | Permanent for that hostname, no retry | Clear error, continue other hosts and later cycles | `1` (failed update) |
| `abuse` | Account blocked | Permanent, no retry | Clear error, stop updater with exit `1` | `1` |
| Unrecognized or empty body | Protocol/configuration problem | No retry | Log and continue next cycle | `1` (failed update) |
| HTTP 5xx, HTTP 429, network error, body read error, per-attempt timeout | Transient | Up to 3 attempts total, bounded exponential backoff | Log after final attempt, continue next cycle | `1` (failed update) |
| Other non-2xx HTTP status (for example 403/404) | Non-retryable unexpected response | No retry | Log and continue next cycle | `1` (failed update) |

Retry and timeout details for the DynHost client:

- At most 3 attempts per update call. Backoff is 250 ms after the first failed
  attempt and 500 ms after the second (exponential, capped at 2 s in the client
  API). Backoff and in-flight requests are canceled when the parent context is
  canceled.
- Each attempt has a 10 s request timeout. The YAML `timeout` setting applies to
  IP detection services, not to DynHost.
- Transient failures include network/transport errors, response read errors,
  HTTP 429, and any HTTP 5xx. `badauth`, HTTP 401, `nohost`, `abuse`, other
  non-2xx statuses, and unrecognized response bodies are never retried.
- Errors never contain the DynHost username or password. Credentials are sent
  only in the `Authorization` header; they are not placed in URLs or logs.

If OVH returns HTTP 401:

1. Set `dynhost.endpoint` to OVH's documented URL,
   `https://dns.eu.ovhapis.com/nic/update`.
2. Use the DynHost login from **Domains & DNS → DynHost → Logins** (the full
   login has the form `domain.tld-suffix`), not your OVH account email, and its
   DynHost password. The login must be authorized for the configured hostnames.
3. Put only the credential value in each secret file. Trailing whitespace and
   newlines are trimmed: OVH's API is known to return HTTP 401 if a trailing
   newline is included in the Basic Auth password, and `dynhost` removes it.

## Docker image

The [`Dockerfile`](Dockerfile) has two stages:

1. Builder: `golang:1.26-alpine`, installs `ca-certificates`, downloads Go
   modules, and builds with `CGO_ENABLED=0`, `GOOS=linux`, and the `netgo` and
   `osusergo` build tags for a fully static binary. Version, commit, and build
   date are injected with `-ldflags`. The base image can be overridden with the
   `BASE_IMAGE` Docker build argument (or `make docker-build
   BASE_IMAGE=...`) to pin a digest or use a mirror.
2. Runtime: `FROM scratch`, containing only:
   - `/dynhost` (static binary)
   - `/etc/ssl/certs/ca-certificates.crt` (CA bundle)

The runtime stage sets `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`,
`USER 65534:65534`, and `ENTRYPOINT ["/dynhost"]`. There is no shell, package
manager, or extra binary. The binary needs no writable filesystem, so
`read_only: true` works in Compose.

Only `cmd/`, `internal/`, `go.mod`, and `go.sum` are copied into the builder;
local config and secret directories are excluded from the build context by the
Dockerfile and [`.dockerignore`](.dockerignore).

The example [`docker-compose.yml`](docker-compose.yml):

```yaml
services:
  dynhost:
    image: ghcr.io/ghostinoo/ovh-dyndns-manager:latest
    restart: on-failure:5
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    configs:
      - source: dynhost_config
        target: /config/config.yml
    secrets:
      - source: ovh_dynhost_username
        target: /run/secrets/ovh_dynhost_username
      - source: ovh_dynhost_password
        target: /run/secrets/ovh_dynhost_password
    # command: ["--log-level", "debug"]

configs:
  dynhost_config:
    file: ./config.yml

secrets:
  ovh_dynhost_username:
    file: ./secrets/ovh_dynhost_username
  ovh_dynhost_password:
    file: ./secrets/ovh_dynhost_password
```

Compose `secrets` in non-Swarm mode mount the files at
`/run/secrets/<secret-name>`; the long syntax above states those targets
explicitly. The secret values are not visible in the container environment,
`docker inspect` environment output, or the YAML configuration. Standalone
Compose mounts file secrets as read-only bind mounts and ignores the long-syntax
`uid`, `gid`, and `mode` options; the host files therefore need to be readable
by the container's numeric `65534:65534` identity, as in the quick start. The
files are not vault-encrypted, so protect them on the host.

An equivalent one-off `docker run` command:

```sh
docker run --rm --read-only \
  -v "$PWD/config.yml:/config/config.yml:ro" \
  -v "$PWD/secrets/ovh_dynhost_username:/run/secrets/ovh_dynhost_username:ro" \
  -v "$PWD/secrets/ovh_dynhost_password:/run/secrets/ovh_dynhost_password:ro" \
  ovh-dyndns-manager:local --once
```

A plain `docker run -v` mount also preserves host ownership and permissions, so
use the same `chgrp 65534`/`chmod 640` (or stricter ownership) setup for the
secret files as described in the quick start.

## GitHub Actions and GHCR

[`.github/workflows/docker.yml`](.github/workflows/docker.yml) runs on every push
to `main`:

1. **Test job**: checks out the repository, sets up Go from `go.mod`, runs
   `go vet ./...` and `go test -race ./...`.
2. **Docker job** (needs the test job): sets up QEMU and Buildx, logs in to
   `ghcr.io` with `GITHUB_TOKEN`, and builds/pushes `linux/amd64` and
   `linux/arm64` images with `docker/build-push-action`.

The workflow default permission is `contents: read`; the Docker job additionally
requests `packages: write` for the GHCR push. The image name is computed from
`github.repository` after lowercasing it, as GHCR requires:

```text
ghcr.io/ghostinoo/ovh-dyndns-manager:latest
ghcr.io/ghostinoo/ovh-dyndns-manager:<full 40-character commit SHA>
```

If the repository is moved to another owner or renamed, the workflow's computed
image name follows it; update the `image:` line in `docker-compose.yml`
accordingly.

The build passes `VERSION`, `COMMIT`, and `BUILD_DATE` as build arguments, and
uses the GitHub Actions cache for BuildKit layers. To connect this checkout to
GitHub:

```sh
git remote add origin git@github.com:<owner>/<repo>.git
git push -u origin main
```

If the organization restricts `GITHUB_TOKEN` package writes, allow package
creation/writes for the workflow in the repository/organization settings. GHCR
packages are private by default; either make the package public or log the
Docker host in to `ghcr.io`.

## Local development and tests

Requirements: Go 1.24 or newer for local builds/tests, plus Docker with Compose
v2 for image and Compose checks.

```sh
make build                      # bin/dynhost (static for the host OS)
make test                       # go test ./...
make test-race                  # go test -race ./...
make vet                        # go vet ./...
make docker-build               # ovh-dyndns-manager:local
make docker-build IMAGE=my-registry.example/dynhost:dev
```

The [`Makefile`](Makefile) injects version, short commit, and UTC build date via
linker flags. `VERSION`, `COMMIT`, `BUILD_DATE`, `BINARY`, and `IMAGE` can be
overridden on the `make` command line.

Run a local cycle against a fake HTTP DynHost endpoint (services still have to
be HTTPS):

```sh
cp config.example.yml config.yml
./bin/dynhost \
  --config config.yml \
  --dynhost-username-file secrets/ovh_dynhost_username \
  --dynhost-password-file secrets/ovh_dynhost_password \
  --once
```

Tests use only `httptest` servers and temporary files; no real OVH credentials
or live network access are needed. Coverage includes:

- YAML parsing, defaults, strictness, credential-key rejection, hostname and
  family validation, and value loading.
- Secret file trimming, missing/empty files, and error messages that do not
  contain secret values.
- IP extraction from plain text, JSON, HTML, sentences, and wrong-family or
  malformed bodies.
- Consensus thresholds, ties, failed services, distinct-service counting,
  response-size bounds, concurrency, and per-request timeout/cancellation.
- DynHost URL construction, query encoding, Basic Auth, every response status,
  transient retries and backoff bounds, request timeout, cancellation, and
  credential-free errors.
- Runner family restrictions, service-less families, detection failures,
  fatal/non-fatal update errors, logging, the immediate first cycle, ticker
  cycles, and graceful cancellation.
- CLI flag parsing, help/version behavior, usage errors, and startup failures
  (missing/invalid config, credential rejection, missing/empty secrets, bad
  `--log-level`), plus an end-to-end `--once` run against local TLS IP services
  and a fake DynHost endpoint, including the `badauth` and HTTP 401 exit paths.

## Project layout

```text
cmd/dynhost/            CLI flags, startup wiring, signal handling, logging
internal/config/        YAML schema, defaults, validation, credential rejection
internal/secrets/       Secret file reading and trimming
internal/ipdetect/      Concurrent IP-service queries, extraction, consensus
internal/dynhost/       DynHost HTTP client, response parsing, retries
internal/runner/        Update cycle orchestration, scheduler, logging
config.example.yml      Example configuration
docker-compose.yml      Compose example using configs and secrets
Dockerfile              Multi-stage build ending in FROM scratch
.github/workflows/      Test, build, and GHCR push workflow
Makefile                build, test, test-race, vet, docker-build, clean
```

The scheduler, detector, and DynHost client are separate packages and are
tested without Docker. The runner depends on small `IPDetector` and `Updater`
interfaces, which is how tests inject fake detection and update behavior.

## Security notes and limitations

- **DynHost only.** There is no OVH REST API support, no application key or
  consumer key handling, and no `go-ovh` dependency.
- **Credentials come only from files.** YAML keys that look like credentials are
  rejected, and no secret values are read from environment variables. Ensure
  files are readable by UID/GID `65534` inside the container: standalone Compose
  and `docker run -v` bind-mount the host files with their host ownership and
  permissions, so `chmod 600` files owned by another host user are not readable
  by default. Use the group/ownership setup in the quick start.
- **HTTPS is required for IP services and strongly recommended for DynHost.**
  The client sends Basic Auth to `dynhost.endpoint`; a plain `http://` endpoint
  exposes the credentials on the network. HTTP is allowed there only to make
  local testing and future endpoint changes possible. Keep the default HTTPS
  endpoint in production.
- **Public IPs are not filtered by range.** Values such as documentation,
  private, or loopback addresses are accepted if the configured services agree
  on them, which keeps local mock setups possible. Use trusted detection
  services and a consensus threshold of at least 2.
- **No last-IP cache.** DynHost is called every cycle; `nochg` is the normal
  response when nothing changed.
- **Subdomains are managed only in YAML.** There is no add/remove/list CLI.
- **IPv6 is best-effort.** Without consensus or without `ipv6_services`, AAAA
  updates are skipped with a warning while IPv4 continues.
- **No subdomain management, read API, or record queries.** DynHost does not
  expose record reads, so no state is fetched from OVH.
