# PastureStack Authentication Service

Authentication Service provides the compatible external-identity-provider,
token, identity lookup, reload, OpenID Connect, and SAML endpoints required by
the preserved control-platform authentication flow.

PastureStack is an independent community effort to preserve, audit, and modernize the Rancher 1.6 ecosystem. It is not affiliated with or endorsed by Rancher Labs or SUSE.

**Upstream:** [`rancher/rancher-auth-service`](https://github.com/rancher/rancher-auth-service). This GitHub fork preserves upstream history, authorship, dates, tags, licenses, and bundled dependency notices; PastureStack maintenance is consolidated into one commit after the preserved upstream boundary.

## Project status

This checkout targets `v0.4.49` with `golang.org/x/net` v0.64.0 and
`golang.org/x/crypto` v0.60.0. It retains Ubuntu 26.04 support and the existing
JWT, cookie, TLS, LDAP, GitHub, Shibboleth,
dependency, and build maintenance. It includes a provider-neutral OpenID Connect
authorization-code client with discovery, PKCE S256, nonce validation,
asymmetric ID-token verification, UserInfo subject matching, custom
certificate-authority support, and a test-before-enable recovery flow.
Successful staged sign-in also produces a short-lived, audience-bound,
single-use signed identity proof. The control platform uses that proof for an
explicit account-link or reassignment decision; profile fields are never
trusted as implicit account-matching keys.

Release `v0.4.42` retains the source-versus-policy separation introduced in
`v0.4.41` and also repairs the non-secret control-platform identity contract
for an already stored OIDC provider. Startup, reload, and policy-only updates
reconcile the OIDC user type, identity separator, provider selection, lookup
capability, and external-provider flag in a fail-closed order without reading
the client secret or repeating discovery. This lets databases upgraded from an
older release recover from incomplete common settings instead of failing the
final token exchange with `Identity externalIdType is invalid`.

The release separates OIDC identity-source changes from site-access
policy changes. An already-enabled provider can change access mode and its
OIDC user/group allowlist without repeating discovery, emitting a provider
reload generation, or repeating the five-minute local recovery ceremony.
Initial enablement, provider switches, and changes to the
discovery URL, client credentials, custom CA, scopes, PKCE, or identity claims
still require fresh local recovery and provider validation. Access expansion
requires a single-use MFA confirmation bound to the authenticated operator and
the canonical request digest. Unrestricted mode always persists an explicit
empty allowlist; restricted and required modes accept and deduplicate only
`oidc_user` and `oidc_group` identities. Stable error codes distinguish local
recovery, MFA confirmation, and invalid access-policy failures.
The unrestricted transition sends an explicit empty allowlist value on the
platform API wire. This prevents the generated client's `omitempty` behavior
from turning a requested clear into an omitted field and retaining stale
restricted identities in the database.
The legacy-settings importer now runs only before the encrypted `auth.config`
object exists. Once migration has completed, a process restart cannot replay
empty legacy OIDC keys over the authoritative access mode or allowlist. This
keeps restricted `oidc_user` and `oidc_group` entries intact across service and
Server container restarts while retaining the one-time migration path for old
installations.
Platform setting events can request a reload after a policy save. When the
active OIDC provider and identity source are unchanged, that reload now adopts
the persisted access policy in memory without repeating discovery, key
retrieval, or provider construction. Startup, first enablement, provider
switches, and identity-source changes retain the full initialization path.

Product-owned imports, executable names, CLI settings, client variables, and
operator messages use PastureStack naming.

## Configuration

Use `--platform-url`, `--platform-access-key`, and `--platform-secret-key`, or their `PLATFORM_*` environment variables. Historical `cattle-*` and `CATTLE_*` aliases remain for migration. RSA signing keys and the encrypted authentication configuration key are required. Set `PASTURESTACK_LOCALE=en-US` or `zh-TW` for operator messages.

## Build and test

From a Docker-capable Linux host:

```sh
make test
make build
make package
```

The build pins Go 1.27.5. For the Linux/amd64 package, set
`VERSION_OVERRIDE=v0.4.49`. The expected archive is
`authentication-service-0.4.49-linux-amd64.tar.xz`. Keep the build unprivileged,
with no nested Docker client or host socket. Only the matching signed release
is suitable for inclusion in Server.

Before enabling GitHub Enterprise, OpenID Connect, or URL-based SAML metadata,
the server operator must authorize every exact external origin through
`PASTURESTACK_AUTH_ALLOWED_EXTERNAL_ORIGINS`. The value is a comma-separated
list of origins such as `https://login.example.com,https://keys.example.com`;
entries must not contain paths, queries, credentials, or fragments. GitHub.com
and `api.github.com` are built in for the GitHub provider. Provider JSON,
discovery documents, metadata documents, pagination links, and redirects
cannot extend this list. Cross-origin redirects are rejected so OAuth client
secrets and bearer tokens are never forwarded to another origin.

The build image is pinned to an Ubuntu 26.04 digest and the official Ubuntu
snapshot recorded in `ubuntu-apt.lock`. Every directly installed APT package,
including GCC and libc development headers used only by race tests, has an
exact version. Snapshot updates and package versions must move together and
pass the manual security gate before release.

See [OpenID Connect](docs/openid-connect.md),
[COMPATIBILITY.md](COMPATIBILITY.md), [SECURITY.md](SECURITY.md), and
[ORIGIN.md](ORIGIN.md).

## License and attribution

The inherited project remains licensed under [Apache License 2.0](LICENSE). Copyright and attribution for inherited work and vendored dependencies remain with their respective authors and contributors. PastureStack contributors claim authorship only for their own changes.

## Build security

Build and runtime versions are checksum-pinned in the build recipe. Release
checks verify the actual executable dependencies, package inventory and SBOM;
source declarations alone do not establish installed versions. Raw scan reports
and the exact vendor-unfixed review ledger remain part of the release evidence.

## Release verification

Use the [published assets](https://github.com/PastureStack/authentication-service/releases)
for deployment. Verify the producer, archive digest, signature and SBOM together.
The build must retain its dependency graph and reviewed exclusions. Package
verification and the Server sign-in test must both pass.

### Complete build-environment gate

The Dapper scan retains all severities and requires nonempty package analysis for the expected Go binaries. Any available fixed version fails, including Low, Medium and Unknown findings. Other Low/Medium findings require an exact package/version/PURL entry backed by the official vendor tracker. The pinned userspace kernel-header exception additionally requires the reviewed CVE set, actual header payload paths, and absence of kernel images/modules; it never permits an available fix. Unknown module findings require the separately verified exact source package graph, not a generic severity exemption.
