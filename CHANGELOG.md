# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Nothing should go in this section, please add to the latest unreleased version
  (and update the corresponding date), or add a new version.

## [0.23.1] - 2026-12-14

### Changed
- `ClientV2.BatchRetrieveSecrets` and `BatchRetrieveSecretsSafe` (and their
  `...Request` builders) send the beta V2 `Accept` header
  (`application/x.secretsmgr.v2beta+json`) again, as a client of the batch
  endpoints does not work without it. All other V2 calls keep the stable header.

## [0.23.0] - 2026-12-07

### Added
- `ClientV2.ReplaceStaticSecret` replaces a static secret (`PUT /secrets/static/<id>`): its
  value, MIME type and annotations. It is a replace, so annotations and a MIME type that
  aren't sent are removed. An empty value isn't sent (the server ignores it), and a value
  that isn't valid UTF-8 is refused, since JSON would corrupt it. (CNJR-16443)

### Security
- Upgraded `github.com/labstack/echo/v4` to v4.16.6 (from v4.16.0) in the
  internal `swafake` test module, for a critical Snyk issue (Incorrect
  Authorization). `swafake` is test-only; the SDK doesn't import echo.

## [0.22.0] - 2026-12-04

### Changed
- All V2 APIs are released, so they work without
  `CONJUR_ENABLE_UNRELEASED_V2`: authenticators, branches, groups and group
  membership, annotations, workloads, permissions, safes and safe secrets,
  static secrets, and issuer issue/sign. `SetAuthenticatorEnabled` on SaaS
  works again, as it uses the V2 authenticators API. This reverts the
  refusal added in 0.20.0; the platform and version checks are unchanged, so
  the SaaS-only APIs are still refused on Self-Hosted and the others need
  Self-Hosted 1.29.0 or later. `CONJUR_ENABLE_UNRELEASED_V2` is kept for V2
  APIs added before their release. (CNJR-15913)

## [0.21.0] - 2026-12-02

### Added
- `ClientV2.AddAuthnDescriptor`, `GetAuthnDescriptor` and
  `ReplaceAuthnDescriptor` for the workload's `authn-descriptors` sub-resource.
  `AddAuthnDescriptor` returns the API key of an `api_key` descriptor; it's the
  only call that does.
- `ClientV2.ReplaceGroup` replaces a group's annotations (`PUT`); none clears them.
- `ClientV2.ReplaceAuthenticator` replaces an authenticator's enabled flag, data
  and annotations (`PUT`), clearing what it doesn't send, and
  `ClientV2.DeleteAuthenticatorAnnotation` removes one annotation. On
  Self-Hosted both need 1.29.0 or later, like the other V2 authenticator calls.
- A `Filter` field on `GroupFilter`, `BranchFilter`, `WorkloadFilter`,
  `AuthenticatorFilter` and `SafeFilter`, sent as the `filter` query parameter,
  for example `name contains prod` or `type eq jwt`. Clauses are combined with
  `and` only. On `SafeFilter` it's joined to the `SafeType` filter with `and`.

### Changed
- V2 calls send the stable `application/x.secretsmgr.v2+json` Accept header
  instead of `application/x.secretsmgr.v2beta+json`. `GetManagedSecretValue`
  and `GetDynamicSecretValue` keep the beta one, the only one SaaS takes on
  that route.
- `Workload` and `WorkloadFields` have only the fields of the published API.
  `Workload` has `Name`, `Branch`, `Type`, `Subtype` (new: gke, openshift, eks
  or aks, for the `kubernetes` type), `Annotations`, and the server-set
  `IdentitySource` and `CreatedAt`. `WorkloadFields`, the body of
  `UpdateWorkload` and `ReplaceWorkload`, has only `Annotations`.
  - Removed from both: `AuthnDescriptors`, `RestrictedTo` and
    `AuthenticationSource`. Removed from `Workload`: `Owner`, which SaaS
    refuses on create.
  - A workload is created without authn descriptors. Add one with
    `AddAuthnDescriptor`, which also returns an `api_key` descriptor's API
    key, and read them with `ListAuthnDescriptors`. `ReplaceWorkload` keeps
    them.
- `GroupMember.Validate` no longer checks the kind; the server does. SaaS takes
  `user`, `workload`, `group`, `swa` and `cp`, with `host` as an alias for
  `workload`, and lists members as `workload`, which the SDK used to refuse.
- `ManagedSecretCreate.Value` is optional, as on the server: a secret created
  without one has no version until a value is set.

### Fixed
- V2 batch secret retrieval (`BatchRetrieveSecrets`, `BatchRetrieveSecretsSafe`,
  `POST /secrets/values`) works again on SaaS without
  `CONJUR_ENABLE_UNRELEASED_V2`. A regression in 0.20.0 refused it as
  unreleased, so clients that pick V2 by capability, such as the Secrets
  Provider for Kubernetes, fell back to v1 without an error. It stays SaaS
  only; the other V2 APIs are still unreleased. (CNJR-16443)
- `CertificateIssue` and `CertificateSign` escape the issuer name as one path
  segment and refuse empty, `.` and `..`, so a name can't reach another route.

## [0.20.0] - 2026-11-25

### Added
- `ClientV2.ListAuthnDescriptors` lists a workload's authn descriptors
  (`GET /workloads/<id>/authn-descriptors`). SaaS no longer returns them with
  the workload, so `GetWorkload` and `ListWorkloads` leave
  `Workload.AuthnDescriptors` empty.
- `Client.SetAuthenticatorEnabled` enables or disables an authenticator by its
  `authn-<type>/<name>` id, using the V2 API on SaaS and v1 on Self-Hosted.
- `ParseAuthenticatorID` splits an `authn-<type>/<name>` id into a V2 type and
  name, mapping `iam` to `aws_iam` and `cert` to `certificate`.
- `AuthenticatorFilter` for paging `ClientV2.ListAuthenticators`. SaaS ignores
  it for now and returns its whole list, at most 1000 authenticators.
- `AuthenticatorPatch` for partial V2 authenticator updates.
- `AuthenticatorResponse.CreatedAt`, which SaaS sends.
- `ClientV2.ListWorkloads` (paged with `WorkloadFilter`), `ReplaceWorkload`
  and `DeleteAuthnDescriptor` for Secrets Manager SaaS.
- `ClientV2.BatchRetrieveSecretsSafe` and `BatchRetrieveSecretsSafeRequest`
  retrieve a batch of secrets with binary values too. They ask the server to
  base64-encode the values (`encode_values`) and return them decoded, where
  `BatchRetrieveSecrets` gets a per-secret 406 for a value that isn't valid
  UTF-8. (CNJR-15241)

### Changed
- The V2 APIs that aren't released yet are refused, on SaaS and Self-Hosted,
  with a `contract.FeatureNotSupportedError` (`Unreleased` set) before any
  request is sent: authenticators, branches, groups and group membership,
  annotations, workloads, permissions, safes and safe secrets, static secrets,
  V2 batch secret retrieval, and issuer issue/sign. `SetAuthenticatorEnabled`
  on SaaS is refused too, as it calls the V2 authenticators API. SWA and
  authentication are unchanged. Set `CONJUR_ENABLE_UNRELEASED_V2=true` to use
  them anyway. (CNJR-15913)
- `ClientV2.UpdateAuthenticator` takes an `*AuthenticatorPatch` instead of
  `enabled bool`. `ClientV2.SetAuthenticatorEnabledV2` keeps the old behaviour.
- `ClientV2.ListAuthenticators` takes an `*AuthenticatorFilter`; pass `nil` for
  the server's default page.
- On Self-Hosted, `ClientV2.UpdateAuthenticator` refuses a patch that sets
  annotations or data, or doesn't set enabled, before sending it. The
  Self-Hosted V2 `PATCH` only changes enabled, and answered such a patch with a
  422 "Missing required parameter: enabled."

### Fixed
- `ClientV2.UpdateAuthnDescriptor` and `DeleteAuthnDescriptor` use the workload's
  `authn-descriptors` sub-resource. The server moved the descriptor `PATCH` and
  `DELETE` there from `authn_descriptors`, and answered the old path with a 404.
  `UpdateAuthnDescriptor` reads the updated descriptor whether or not the
  response wraps it in `authn_descriptor`.
- Resource, role and policy IDs containing a space are now sent with `%20`
  instead of `+` in the URL path, so lookups such as `conjur role exists` no
  longer return 404 for IDs like `SCIM Config`. (CNJR-16227)
- The same applies to authenticate URLs (login, IAM host ID) and issuer IDs,
  which also encoded a space as `+`. (CNJR-16227)
- `ConjurError` parses V2 error bodies, so `Error()` returns the server's
  message instead of the raw JSON. `Code` stays the HTTP status.
- Authenticator management requests escape the type and name in the URL path
  and reject `.`, `..` and empty segments before sending, so a name can no
  longer address a different resource.
- `AuthenticatorResponse` leaves `branch` out of its JSON when it's empty, as
  SaaS responses do, instead of adding `"branch": ""`.
- The V2 authenticator calls address the GCP authenticator as `gcp/default`,
  as both servers route it, instead of `gcp`, which got a 404.
- Correction to the 0.16.0 `server_version` entry: a saved version that rules
  out a call is not re-checked with the server. After an upgrade, remove
  `server_version` from `.conjurrc` if a call is still refused.

### Security
- Upgraded `github.com/oapi-codegen/runtime` to v1.9.0 (from v1.7.0), in both
  the main module and the internal `swafake` module. (CP-29248)
- Removed the `replace` pins for `github.com/klauspost/compress` and
  `github.com/labstack/echo/v4` from `go.mod`. They only existed to override
  versions pulled in by `oapi-codegen/runtime` v1.7.0, which v1.9.0 no longer
  requires.
- Upgraded `golang.org/x/net` to v0.60.0 in the internal `swafake` module.
- Bumped the Go version of the internal `swafake` module to 1.26.10.

## [0.19.0] - 2026-11-09

### Added
- `Client.SetAuthenticatorEnabled` enables or disables an authenticator by its
  `authn-<type>/<name>` id, using the V2 API on SaaS and v1 on Self-Hosted.
- `ParseAuthenticatorID` splits an `authn-<type>/<name>` id into a V2 type and
  name, mapping `iam` to `aws_iam` and `cert` to `certificate`.
- `AuthenticatorFilter` for paging `ClientV2.ListAuthenticators`. SaaS ignores
  it for now and returns its whole list, at most 1000 authenticators.
- `AuthenticatorPatch` for partial V2 authenticator updates.
- `AuthenticatorResponse.CreatedAt`, which SaaS sends.
- `ClientV2.ListWorkloads` (paged with `WorkloadFilter`), `ReplaceWorkload`
  and `DeleteAuthnDescriptor` for Secrets Manager SaaS.
- `ClientV2.BatchRetrieveSecretsSafe` and `BatchRetrieveSecretsSafeRequest`
  retrieve a batch of secrets with binary values too. They ask the server to
  base64-encode the values (`encode_values`) and return them decoded, where
  `BatchRetrieveSecrets` gets a per-secret 406 for a value that isn't valid
  UTF-8. (CNJR-15241)

### Changed
- `ClientV2.UpdateAuthenticator` takes an `*AuthenticatorPatch` instead of
  `enabled bool`. `ClientV2.SetAuthenticatorEnabledV2` keeps the old behaviour.
- `ClientV2.ListAuthenticators` takes an `*AuthenticatorFilter`; pass `nil` for
  the server's default page.
- On Self-Hosted, `ClientV2.UpdateAuthenticator` refuses a patch that sets
  annotations or data, or doesn't set enabled, before sending it. The
  Self-Hosted V2 `PATCH` only changes enabled, and answered such a patch with a
  422 "Missing required parameter: enabled."

### Fixed
- `ConjurError` parses V2 error bodies, so `Error()` returns the server's
  message instead of the raw JSON. `Code` stays the HTTP status.
- Authenticator management requests escape the type and name in the URL path
  and reject `.`, `..` and empty segments before sending, so a name can no
  longer address a different resource.
- `AuthenticatorResponse` leaves `branch` out of its JSON when it's empty, as
  SaaS responses do, instead of adding `"branch": ""`.
- The V2 authenticator calls address the GCP authenticator as `gcp/default`,
  as both servers route it, instead of `gcp`, which got a 404.
- Correction to the 0.16.0 `server_version` entry: a saved version that rules
  out a call is not re-checked with the server. After an upgrade, remove
  `server_version` from `.conjurrc` if a call is still refused.

## [0.18.1] - 2026-11-05

### Fixed
- Resource, role and policy IDs containing a space are now sent with `%20`
  instead of `+` in the URL path, so lookups such as `conjur role exists` no
  longer return 404 for IDs like `SCIM Config`. (CNJR-16227)
- The same applies to authenticate URLs (login, IAM host ID) and issuer IDs,
  which also encoded a space as `+`. (CNJR-16227)

## [0.18.0] - 2026-11-03

### Removed
- `GroupsResponse.HasMore` and `GroupMembersResponse.HasMore`. To page through
  `ClientV2.ReadGroups` or `ListGroupMembers`, advance the filter's `Offset`
  by the length of each page until it reaches `Count`. (CNJR-15228)

## [0.17.1] - 2026-11-02

### Fixed
- Name `CONJUR_AUTHN_TOKEN_FILE` (not `CONJUR_AUTHN_TOKEN`) when the token read from
  that file is invalid. Adds `authn.NewTokenFromSource`. (CNJR-15385)
- "SPIFFE Workload API still unavailable after N retries" now includes the last
  underlying gRPC error. (CNJR-15385)
- JWT-SVID fetches from the SPIFFE Workload API are bounded by `CONJUR_SPIFFE_TIMEOUT`
  (Go duration or seconds, default 15s) instead of waiting forever on an agent that
  never answers; a timeout reports that the Workload API did not respond. (CNJR-15385)
- When JWT authentication fails with an already-expired JWT (for example a JWT-SVID
  that expired shortly before use), the error now says the JWT expired and how long
  ago, and a warning is logged when such an SVID is fetched. (CNJR-15385)

## [0.17.0] - 2026-10-29

### Added
- `ClientV2.DeleteAnnotation` removes one annotation from a workload, group or
  branch, and `SupportedAnnotationKinds` and `SupportedAnnotationKindNames` list
  those kinds. On Self-Hosted only group annotations are supported.
- `ClientV2.SetAnnotation`, `GetAnnotation` and `ListAnnotations` set, read and
  list annotations on a workload, group or branch. The V2 API has no routes for
  them, so they go through the resource: set patches it with only that
  annotation, which the server merges, and get and list read it. They accept
  the same kinds and have the same platform support as `DeleteAnnotation`, and
  a missing annotation is an HTTP 404 `*response.ConjurError`.
- `SetAnnotation` refuses, before sending, what the server would: an empty or
  blank value (delete the annotation instead), a name or value holding `<`, `>`
  or `'`, a name over 128 or a value over 512 characters, and on a workload the
  names that are workload fields. `SetAnnotation`, `GetAnnotation` and
  `DeleteAnnotation` refuse the names `.` and `..` and any holding `../` or
  `..\`, which the server cannot delete safely.
- `contract.CapabilityBranchAnnotationsV2`, which branch annotations need. It is
  SaaS-only, and the annotation methods and their request builders check it.
- `ClientV2` permission methods for workloads, groups, branches and safes:
  `GrantPermission`, `UpdatePermission`, `RevokePermission` and
  `ListPermissions`, with their `*PermissionRequest` builders.
  `PermissionFilter` pages `ListPermissions`. `SupportedPermissionKinds` and
  `SupportedPermissionKindNames` list the resource kinds the SDK has routes
  for; the service validates the privileges and grantee kinds, and its errors
  are returned as `*response.ConjurError`. `UpdatePermission` creates the grant
  when the subject has none. Permissions are SaaS-only for every kind;
  Self-Hosted refuses the methods and the builders with
  `contract.CapabilityPermissionsV2`.
- `ClientV2` safe methods for Secrets Manager SaaS: `CreateSafe`, `GetSafe`,
  `GetSafeExtended` (with the secret count), `ListSafes`, `UpdateSafe` (PATCH:
  empty fields are kept and annotations merge), `ReplaceSafe` (PUT: empty
  fields are cleared) and `DeleteSafe`. `SafeFilter.SafeType` filters
  `ListSafes` by safe type.
- `ClientV2` safe secret methods for Secrets Manager SaaS, with their request
  builders. Managed safes: `CreateManagedSecret`, `ListManagedSecrets`,
  `GetManagedSecretMetadata`, `GetManagedSecretValue` (latest or a given
  version), `SetManagedSecretValue`, `PatchManagedSecret` (PATCH: omitted fields
  are kept) and `ReplaceManagedSecret` (PUT: omitted optional fields are
  cleared). Dynamic safes: `CreateDynamicSecret`, `ListDynamicSecrets`,
  `GetDynamicSecretMetadata`, `GetDynamicSecretValue`, `PatchDynamicSecret` and
  `ReplaceDynamicSecret`. `DeleteSecret` deletes a secret from either type.
  `ListSafeSecretParams` pages the listings. `SetManagedSecretValue` sends the
  value raw, so binary, non-UTF-8 and surrounding whitespace are stored exactly,
  whereas the create, patch and replace methods send it as JSON, which must be
  valid UTF-8 and has surrounding whitespace trimmed by the server.

### Changed
- `ClientV2.UpdateBranch` and `ClientV2.DeleteBranch` return typed results
  (`*Branch` and `error`) instead of raw bytes, and `UpdateBranch` sends the
  full `branch/name` identifier. `Branch` gains `CreatedAt`. Branch
  identifiers reject `.`, `..` and empty segments, and `UpdateBranchRequest`
  rejects an empty one instead of sending the update to the branch list.
  Identifiers such as `data/`, `/data/x` and `data//x`, which have an empty
  segment, are now rejected before a request is sent.

### Security
- SPIFFE: zero the X.509-SVID private key PEM after it is parsed, and zero a
  cached JWT-SVID's bytes when it is replaced on refresh. The
  `string` returned to callers is an immutable copy and is not zeroed.
  (CNJR-14674)

### Fixed
- SPIFFE: `selectBySpiffeID` returns an error instead of index 0 when the
  Workload API returns no SVIDs and `CONJUR_SPIFFE_ID` is unset. (CNJR-14674)

## [0.16.2] - 2026-10-15

### Security
- Upgraded Go to 1.26.10.

### Changed
- `response.ConjurErrorDetails.Details` is now `any` instead of
  `map[string]interface{}`. It holds the error body's `details` as decoded
  JSON: an object for not-found and conflict errors, a list for validation
  errors. (CNJR-15237)
- `ClientV2.CreateAuthenticator`, `GetAuthenticator`, `UpdateAuthenticator`
  and `ListAuthenticators` return a nil response with an error, like the other
  V2 methods. They used to return an empty response alongside an HTTP error.
  (CNJR-15237)

### Fixed
- Validation errors now read `<status>. <reason>.`, for example
  `422 Unprocessable Entity. value is not present.`, instead of the raw JSON
  response body followed by the reason. The server sends them with `details`
  as a list, which did not decode into the map `ConjurErrorDetails.Details`
  used to be. This applies to the V1 and V2 APIs. (CNJR-15237)
- `TokenFileAuthenticator` no longer panics with a nil pointer dereference when
  the token file is deleted, renamed or becomes unreadable at runtime.
  `NeedsTokenRefresh` now returns `true` in that case, and `RefreshToken`
  returns the error if the file cannot be stat'ed after it is read. (CNJR-15712)

## [0.16.1] - 2026-10-14

### Fixed
- `CertAuthenticate` now decodes the access token response body even when the
  server omits the `Content-Encoding: base64` response header. Conjur Cloud
  Edge honours `Accept-Encoding: base64` by encoding the body but does not set
  the response header; the client now handles both behaviours. (CNJR-15383)

## [0.16.0] - 2026-10-05

### Added
- Workloads running alongside a SPIRE agent can now authenticate to Conjur via
  authn-jwt using a JWT-SVID without a static token file. Set
  `SPIFFE_ENDPOINT_SOCKET` and `CONJUR_AUTHN_JWT_SERVICE_ID` to enable
  automatic JWT credential sourcing from the Workload API. (CNJR-14841)
- `conjurapi/contract` package holding the SDK's compatibility matrix: which
  APIs each platform supports, and from which server version on Self-Hosted.
  An unsupported call fails with `*contract.FeatureNotSupportedError`, and
  `Client.CapabilityStatus` reports whether an API is available (supported,
  unsupported, or unknown when the server version can't be retrieved).
- The Self-Hosted server version is saved to `.conjurrc` as `server_version`
  once retrieved, so later runs don't look it up again. A saved version that
  would refuse a call is checked with the server again first, in case the
  server was upgraded since.
- Requests carry the server version the client knows in a `Contract-Version`
  header. If the server refuses a request because that version is stale, the
  client retrieves the current version and resends the request once.

### Changed
- On Self-Hosted, the V2 Authenticators, Branches and Groups APIs now need
  server version 1.29.0 or later, up from 1.23.0. `MinVersion` and
  `AuthenticatorsMinVersion` are now "1.29.0".
- The group member calls' not-supported error now names the "Group API", like
  the other group calls, instead of the "Group Membership API".
- Platform and version checks now run in `SubmitRequest`, keyed by the
  request's route, so they also apply to requests built with the `*Request`
  methods and submitted directly. Previously only the convenience methods
  checked.
- The Authenticators API error now reads "Authenticators API is not supported
  in Idira Secrets Manager versions older than 1.29.0", matching the other APIs.
- The LDAP JIT mappings, policy fetch/dry run and public keys checks detect
  SaaS from the configured `Environment`, like the other APIs, instead of the
  appliance URL.
- When a Self-Hosted server's version can't be retrieved, a version-gated
  call's error now includes the reason, e.g. "Branch API is not supported in
  Idira Secrets Manager versions older than 1.29.0 (server version
  unavailable: ...)", and wraps it for `errors.Is`/`errors.As`.
- Public Keys on Self-Hosted 1.27.0 and later now fails client-side with
  "Public Keys is not supported in Idira Secrets Manager versions 1.27.0 and
  later", instead of the "public keys endpoint is not available on this
  server" error built from the server's 404. On Self-Hosted it now needs the
  server version, so it's refused when that can't be retrieved.
- Route matching for the platform and version checks uses `http.ServeMux`
  patterns, so an escaped or unclean path is matched the way a server would
  route it.
- `Config.AddToConjurRc` replaces the key's value if the file already has it,
  instead of appending a duplicate line.

### Fixed
- Concurrent requests on a shared client no longer race on the cached server
  version, and share one version lookup instead of each making their own.
- `IsKeyringAvailable()` now returns `false` on Linux and other platforms that
  use go-keyring's Secret Service backend (FreeBSD+cgo, DragonFly+cgo, NetBSD,
  OpenBSD) when no D-Bus session is reachable without autolaunching a daemon.
  It mirrors the godbus discovery order: checks `DBUS_SESSION_BUS_ADDRESS`,
  then the per-user socket at `/run/user/<uid>/bus` (systemd), then
  `/run/user/<uid>/dbus-session`. Only when all three are absent does it return
  `false`, preventing `dbus-daemon` from being autolaunched as an orphan process
  in headless environments (cron jobs, CI/CD, SSH sessions without a desktop).
  When credential storage is not explicitly configured, clients that would have
  selected keyring fall through to file-based storage automatically. When
  `credential_storage: keyring` is explicitly set and the keyring is
  unavailable, an error is returned. (CNJR-15474)

## [0.15.10] - 2026-09-24

### Added
- `DeleteGroupAnnotation` on `ClientV2`, removing a single annotation key from a group. `UpdateGroup`'s
  PATCH merges annotations and can only add or overwrite a key, never remove one; this is the only way
  to remove an annotation without deleting and recreating the group. (CNJR-15228)

## [0.15.9] - 2026-09-17

### Added
- `SecretValue.Description` on the batch-retrieve response carries the
  server's per-secret error detail, so a partial failure (some secrets 403/404
  while others succeed) is readable per secret instead of being lost. A batch
  larger than `MaxSecretsInSingleBatch` (250) is rejected client-side with an
  actionable error. (CNJR-15240)
- Group v2 CRUD on `ClientV2`: `CreateGroup`, `ReadGroup`, `ReadGroups`
  (paginated via `GroupFilter` + `GroupsResponse.HasMore`), `UpdateGroup`,
  `DeleteGroup`, plus `ListGroupMembers` (paginated). (CNJR-15228)

### Fixed
- Group membership request URLs now percent-escape the member and group
  identifiers per segment and reject path-traversal segments; previously an id
  containing spaces or other URL-significant characters produced a malformed
  request. (CNJR-15228)

## [0.15.8] - 2026-09-14

### Security
- Upgrade the perl packages in the test image to their Debian security-patched
  version (5.40.1-6+deb13u1) to clear CVE-2026-8376, CVE-2026-13221 and
  CVE-2026-42496 inherited from the golang base image. (CNJR-15396)

### Added
- New `conjurapi/spiffe` package: `spiffe.NewProvider()` fetches and caches an
  X.509-SVID from the SPIFFE Workload API and wires it into
  `Config.ClientCertProvider` for authn-cert mutual TLS. Callers that do not
  use this package are unaffected. (CNJR-14839)
- `LoadConfig` automatically wires the SPIFFE Workload API as the cert source
  when `SPIFFE_ENDPOINT_SOCKET` is set, authn-cert is selected (e.g. via
  `CONJUR_AUTHN_CERT_SERVICE_ID`), and no static certificate file or inline PEM
  is configured. No code change is needed; callers can use
  `NewClientFromCertificate(LoadConfig())` with environment variables only. (CNJR-14840)
- Secure Workload Access (SWA) client support, Conjur Cloud only: trust
  domains, server groups, node groups, and servers (full CRUD), plus
  signing-key discovery endpoints (OIDC configuration, JWKS, and CA bundles). (CNJR-15186)

### Changed
- Drop support for go 1.25, add support for 1.27.

## [0.15.7] - 2026-09-02

### Added
- `ClientV2.GetWorkload` reads a workload.
- `ClientV2.UpdateWorkload` updates a workload.
- `ClientV2.UpdateAuthnDescriptor` updates a workload's authentication methods
  by merging new data into a single method.

### Fixed
- `AuthnDescriptor.Data` can now include array-valued fields.

## [0.15.6] - 2026-08-04

### Changed
- A cached access token is now reused only when the client was reconstructed
  from a previously stored session (`newClientFromStored*`). Clients built with
  explicit credentials always re-authenticate instead of preferring a cached
  token. (CNJR-14441)

### Fixed
- `Config.SetIntegrationVersion` now logs directory and release-version read
  failures via `logging.ApiLog.Debugf` instead of discarding the `fmt.Errorf`
  results. (CNJR-14441)

## [0.15.5] - 2026-07-23

### Fixed
- Log a warning when both `CONJUR_SSL_CERTIFICATE` and `CONJUR_CERT_FILE` are
  set; `ReadSSLCert` now annotates file-read errors with the `CONJUR_CERT_FILE`
  path so the cert source is clear in error output (CNJR-14594)
- `CONJUR_AUTHN_TOKEN` parse errors now name the variable and the expected
  token structure instead of surfacing raw Go JSON errors; base64-encoded input
  is detected and produces a specific diagnostic message (CNJR-14594)

## [0.15.4] - 2026-07-14

### Fixed
- `NewClientFromKey` now normalizes the `cloud` `AuthnType` to the standard authn
  endpoint, since API-key auth is never valid for OIDC-only Conjur Cloud users.
  (CNJR-14365)

## [0.15.3] - 2026-07-09

### Added
- Validate authn-cert client certificate and key file paths during `Config.Validate()`
  so missing or unreadable files fail at client construction with clear errors (CNJR-14097)
- Reject cert auth configuration that sets both inline PEM and file path for the same
  credential (ClientCert vs ClientCertFile, ClientCertKey vs ClientCertKeyFile)

## [0.15.2] - 2026-07-09

### Fixed
- Defer `Environment` inference until `ApplianceURL` is set, so integrators that call
  `LoadConfig()`, override config fields, then `NewClient()` get the correct environment.

## [0.15.1] - 2026-07-07

### Changed
- V2 API support is now determined by the configured `Environment` (`saas`) rather than
  a Conjur Cloud hostname match, so Edge deployments running under arbitrary hostnames can
  use V2 endpoints when the environment probe or `CONJUR_ENVIRONMENT=saas` identifies
  them as SaaS. (CNJR-14071)

### Added
- Add support for `authn-ldap` groups and users mappings management (create, show, list, delete). CNJR-14197
- Allow passing AWS credentials explicitly when creating IAM authenticator client. CNJR-14209

## [0.15.0] - 2026-06-10

### Added
- `CredentialStorageMode` with `ReadWrite` and `ReadOnly` settings, configurable via `CONJUR_CREDENTIAL_STORAGE_MODE` and `WithDefaultCredentialStorageMode()` (CNJR-13714)
- `CONJUR_KEYCHAIN_NAMESPACE` and `keychain_namespace` config for per-invocation keyring isolation via namespaced service names (CNJR-13715)

## [0.14.1] - 2026-05-22

### Fixed
- Fix the LDAP authentication flow.

## [0.14.0] - 2026-04-21

### Added
- Support for certificate authentication (`authn-cert`) via mutual TLS (mTLS).
    - New `NewClientFromCertificate(config Config)` constructor.
    - New `Config` fields: `ClientCertFile`, `ClientCertKeyFile`, `ClientCert`, `ClientCertKey`, `CertHostID`.
    - New environment variables: `CONJUR_AUTHN_CERT_SERVICE_ID`, `CONJUR_AUTHN_CERT_FILE`, `CONJUR_AUTHN_CERT_KEY_FILE`, `CONJUR_AUTHN_CERT_HOST_ID`.
    - Transparent certificate rotation via `GetClientCertificate` callback (no restart required when cert files are updated).
    - Both request mode (explicit `CertHostID`) and SPIFFE mode (empty `CertHostID`, host derived from certificate SAN URI) are supported.
    - Private key material is automatically redacted from debug log output.

### Changed
- Improved error message for OIDC token validation failures. CNJR-12880

## [0.13.19] - 2026-03-18

### Changed
- Changed handling of proxy config to assure NO_PROXY support.

## [0.13.18] - 2026-03-13

### Changed
- When using `CONJURAPI_LOG`, create log file with 0600 permissions to ensure logs are not readable by other users. (CNJR-13089)
- Support Go 1.25 and 1.26 (CNJR-13137)

## [0.13.17] - 2026-03-05

### Changed
- Disable V2 Batch Retrieve Secrets API for on-prem.

## [0.13.16] - 2026-02-10

### Added
- Add Batch Fetch Secrets V2 API. (CNJR-12571)

## [0.13.15] - 2026-01-22

### Fixed
- Improved Secrets Manager SaaS host authentication for Cloud environments.

## [0.13.14] - 2025-12-30

### Fixed
- Use the correct header for V2 group membership requests.

## [0.13.13] - 2025-12-23

### Fixed
- Removed unsupported `owner` field from Static Secret requests.
- Don't add "host/" prefix when using JWTHostID if already present. (CNJR-11714)

## [0.13.12] - 2025-12-03

### Changed
- Migrate from unmaintained yaml.v2 to yaml/v3 [cyberark/conjur-api-go#185](https://github.com/cyberark/conjur-api-go/pull/185)

## [0.13.11] - 2025-12-02

### Fixed
- Add Content-Type header to V2 POST/PATCH requests

### Added
- Improved documentation for credential storage options (CNJR-10891)

## [0.13.10] - 2025-11-13

### Fixed
- Define default telemetry header values to ensure successful telemetry data processing.

## [0.13.9] - 2025-10-30

### Changed
- Support Go 1.24 and 1.25 (CONJSE-2067)

## [0.13.8] - 2025-10-27

### Added
- Add Certificate V2 API. CNJR-10829

## [0.13.7] - 2025-10-03

### Added
- Extra validation for authn-iam configuration. CNJR-10225
- Add DisableKeepAlives connection option through configuration or CONJUR_DISABLE_KEEP_ALIVES environment variable

## [0.13.6] - 2025-09-30

### Added
- Allow setting authn-gcp and authn-azure JWT in config

## [0.13.5] - 2025-09-09

### Fixed
- Avoid trying to read a cached token when storage config is `CredentialStorageNone`

### Added
- Add support for automatic AWS IAM authentication using EC2 instance metadata. CNJR-10957
- Add support for automatic Azure authentication. CNJR-10959
- Add Static Secrets V2 API. CNJR-10824
- Add support for automatic GCP authentication using GCP instance metadata. CNJR-10958
- Implemented support for both Secrets Manager Self-Hosted and Secrets Manager SaaS based on the configuration.
  CNJR-9039, CNJR-9043, CNJR-9044, CNJR-9349

## [0.13.4] - 2025-09-08

### Added
- Updated README.md, CONTRIBUTING.md, and SECURITY.md to align with Conjur Enterprise name change to Secrets Manager. (CNJR-10969)
- Add Authenticators V2 API. CNJR-10814
- Add Branches V2 API. CNJR-10817
- Add Workloads V2 API. CNJR-10819

## [0.13.3] - 2025-08-06

### Added
- Default telemetry header

## [0.13.2] - 2025-07-22

### Added
- Improve error handling for missing .netrc file. CNJR-10190

## [0.13.1] - 2025-06-18

### Security
- Update `github.com/sirupsen/logrus` to 1.9.3. CONJSE-2026

## [0.13.0] - 2025-04-24

### Added
- Add Issuer create client method. CNJR-9162
- Add Issuer delete client method. CNJR-9163
- Add Issuer get client method. CNJR-9164
- Add Issuer list client method. CNJR-9165
- Add Issuer update client method. CNJR-9166

## [0.12.15] - 2025-04-02

### Added
- Add support for Go HTTP proxy - see
  [Go docs](https://pkg.go.dev/golang.org/x/net/http/httpproxy#FromEnvironment) for usage
  (CNJR-3068, [cyberark/conjur-cli-go#181](https://github.com/cyberark/conjur-api-go/pull/181))
- Add support for iam, azure and gcp authentication

## [0.12.14] - 2025-03-20

### Fixed
- Fix URL for rotating API keys when using authn-ldap
  (CNJR-9014, [cyberark/conjur-cli-go#153](https://github.com/cyberark/conjur-cli-go/issues/153))

## [0.12.13] - 2025-02-21

### Fixed
- Don't append periods to error messages
  [cyberark/conjur-api-go#105](https://github.com/cyberark/conjur-api-go/issues/105)

### Added
- Expose ability to call resources list endpoint with a count parameter
  to get only the amount of resources after applying filters without
  actually listing the resources.
  CNJR-8654

### Changed
- Use go 1.23 and 1.24

## [0.12.12] - 2025-02-03

### Fixed
- Fix false positive on version check
  (CNJR-7876, [cyberark/conjur-cli-go#152](https://github.com/cyberark/conjur-cli-go/issues/152))

## [0.12.11] - 2025-01-28

### Fixed
- Fix retrieval failure when variable identifier includes colon
  (CNJR-7752, [cyberark/conjur-api-go#82](https://github.com/cyberark/conjur-api-go/issues/82))

## [0.12.10] - 2024-12-27

### Added
- Add functions to retrieve server version (CNJR-7207)

### Fixed
- Checks Conjur server version before using policy dry-run and fetch (CNJR-7207)

## [0.12.9] - 2024-12-13

### Added
- HTTP timeout is now configurable. [cyberark/conjur-cli-go#150](https://github.com/cyberark/conjur-cli-go/issues/150)

## [0.12.8] - 2024-11-19

### Added
- Policy dry-run now returns deleted policy resources. (CNJR-6369)
- Policy dry-run now returns updated policy resources. (CNJR-6111)
- Policy dry-run now returns create policy resources. (CNJR-6110)

## [0.12.7] - 2024-11-18

### Fixed

- Updated `shellescape` package to fix Go error on installation
  [cyberark/conjur-api-go#182](https://github.com/cyberark/conjur-api-go/issues/182)

## [0.12.6] - 2024-10-30

### Security
- Remove debug logging of "Authorization" header when processing requests (CNJR-7025)

## [0.12.5] - 2024-10-23

### Added
- Added RoleMembershipsAll to fetch inherited memberships for a role (CNJR-5213)
- Added support for creating a client using an OIDC token (CNJR-6081)
- Added support for rotating the API key of an authenticated host (CNJR-5699)
- Added support for checking authenticator status (CNJR-6371)
- Return error when trying to call unsupported methods in Conjur Cloud (CNJR-5700)

## [0.12.4] - 2024-08-01

### Added
- Added support for creating hosts with annotations via HostFactory (CNJR-5495)
- Added support for enabling authenticators (CNJR-5548)
- Added support for fetching effective policy (CNJR-5673)

### Security
- Redact "Authorization" header when logging requests using CONJURAPI_LOG (CONJSE-1897)

## [0.12.3] - 2024-07-15

### Changed
- Rename `validate` query parameter to `dryRun` (CNJR-4593)

## [0.12.2] - 2024-07-15

### Changed
- Rename validate policy type definition to Dry Run (CNJR-4593)

## [0.12.1] - 2024-07-08

### Changed
- Automatically add 'api' prefix to Conjur Cloud base URLs (CNJR-5493)
- Default Account to 'conjur' for Conjur Cloud (CNJR-5494)
- Update validate policy type definition (CNJR-4593)

## [0.12.0] - 2024-05-05

### Changed
- Reworked JWT authentication to use standard configuration options (CNJR-4190)

## [0.11.4] - 2024-05-09

### Security
- Rollback to Go 1.20 as a requirement to build conjur-cli-go as FIPS
  compliant (CONJSE-1864)

## [0.11.2] - 2024-04-18

### Changed
- Added validate policy (CNJR-4539)

### Security
- Upgrade to Go 1.22 (CONJSE-1842)

## [0.11.1] - 2023-06-14

### Changed
- Improved error message for failed JWT authentication
  [cyberark/conjur-api-go#169](https://github.com/cyberark/conjur-api-go/pull/169)

### Security
- Upgrade Go to 1.20 and golang.org/x/sys to 0.8.0
  [cyberark/conjur-api-go#175](https://github.com/cyberark/conjur-api-go/pull/175)
- Upgrade ruby in bin/parse-changelog.sh from 2.5 to 3.1
  [cyberark/conjur-api-go#172](https://github.com/cyberark/conjur-api-go/pull/172)

## [0.11.0] - 2023-02-28

### Added
- Added support for Conjur's LDAP authenticator
  [cyberark/conjur-api-go#141](https://github.com/cyberark/conjur-api-go/pull/141)
- Added support for Conjur's OIDC authenticator
  [cyberark/conjur-api-go#144](https://github.com/cyberark/conjur-api-go/pull/144)
- Added `CONJUR_AUTHN_JWT_TOKEN` to support authenticating via authn-jwt with the contents of a JSON Web Token (JWT) [cyberark/conjur-api-go#143](https://github.com/cyberark/conjur-api-go/pull/140)
- Added new API method `CheckPermissionForRole`
  [cyberark/conjur-api-go#153](https://github.com/cyberark/conjur-api-go/pull/153)

### Removed
- Remove all usage of Conjur v4
  [cyberark/conjur-api-go#139](https://github.com/cyberark/conjur-api-go/pull/139)

### Changed
- Resource IDs can now be partially-qualified, adhering to the form
  `[<account>:]<kind>:<identifier>`.
  [cyberark/conjur-api-go#153](https://github.com/cyberark/conjur-api-go/pull/153)
- User and Host IDs passed to their respective API key rotation functions can
  now be fully-qualified, adhering to the form `[[<account>:]<kind>:]<identifier>`.
  [cyberark/conjur-api-go#166](https://github.com/cyberark/conjur-api-go/pull/166)
- The Hostfactory id is no longer required to be a fully qualified id.
  [cyberark/conjur-api-go#164](https://github.com/cyberark/conjur-api-go/pull/164)

### Security
- Upgrade gopkg.in/yaml.v3 indirect dependencies to v3.0.1 and Dockerfile to golang:1.19.5
  [cyberark/conjur-api-go#158](https://github.com/cyberark/conjur-api-go/pull/158)

## [0.10.2] - 2022-11-14

### Fixed
- Fixed bug with `CONJUR_AUTHN_JWT_HOST_ID` environment variable not being read
  [cyberark/conjur-api-go#136](https://github.com/cyberark/conjur-api-go/pull/136)

## [0.10.1] - 2022-06-14
### Changed
- Update testify to 1.7.2
  [cyberark/conjur-api-go#133](https://github.com/cyberark/conjur-api-go/pull/133)

## [0.10.0] - 2022-05-19

### Added
- New `CONJUR_AUTHN_JWT_HOST_ID` environment variable for authn-jwt [cyberark/conjur-api-go#130](https://github.com/cyberark/conjur-api-go/pull/130)

## [0.9.0] - 2022-02-20
### Changed
- Update Dockerfile to use Go 1.17 base image
  [cyberark/conjur-api-go#126](https://github.com/cyberark/conjur-api-go/pull/126)

### Added
- New `CONJUR_AUTHN_JWT_SERVICE_ID` & `JWT_TOKEN_PATH` environment variables as configuration to support authn-jwt
  [cyberark/conjur-api-go#124](https://github.com/cyberark/conjur-api-go/pull/124)

## [0.8.1] - 2021-12-16
### Changed
- Update Golang version to 1.17
  [cyberark/conjur-api-go#121](https://github.com/cyberark/conjur-api-go/pull/121)
- Update Golang version to 1.16.
  [cyberark/conjur-api-go#117](https://github.com/cyberark/conjur-api-go/pull/117)

## [0.8.0] - 2021-09-10
### Changed
- RetrieveBatchSecretsSafe method is updated to use the `Accept-Encoding` header
  instead of `Accept`, consistent with [recent updates on the Conjur server](https://github.com/cyberark/conjur/pull/2065).
  [cyberark/conjur-api-go#99](https://github.com/cyberark/conjur-api-go/issues/99)

### Added
- New check in RetrieveBatchSecretSafe method which will return an error if the `Content-Type` header
  is not set in the response (this indicates Conjur is out of date with the client).
  [cyberark/conjur-api-go#104](https://github.com/cyberark/conjur-api-go/issues/104)

## [0.7.1] - 2021-03-01
### Fixed
- Resources method no longer sends improperly URL-encoded query strings when
  filtering resources with the "Search" parameter. Previously, if you used a
  "Search" value that included a slash "/", the client would return no results
  even if the server had matching resources due to an issue with the URL-encoding.
  [cyberark/conjur-api-go#93](https://github.com/cyberark/conjur-api-go/issues/93)

## [0.7.0] - 2021-02-10
### Changed
- Updated Go versions to 1.15.

### Added
- RetrieveBatchSecretsSafe method, which allows the user to specify the use of the `Accept: base64`
  header in batch retrieval requests. This allows binary secrets to be retrieved from Conjur.
  [cyberark/conjur-api-go#88](https://github.com/cyberark/conjur-api-go/issues/88)

## [0.6.1] - 2020-12-02
### Changed
- Errors from YAML parsing are now breaking and visible in logs.
  [cyberark/conjur-api-go#74](https://github.com/cyberark/conjur-api-go/issues/74)

## [0.6.0] - 2019-03-04
### Added
- Converted to Golang 1.12
- Started using os.UserHomeDir() built-in instead of go-homedir module

## [0.5.2] - 2019-02-06
### Fixed
- Fixed homedir pathing for Darwin/Linux
- Converted from Godep to native go modules for dependency management.

## [0.5.1] - 2019-02-01
### Fixed
- Fix path generation of variables with spaces
- Modify configuration loading to skip options that check home dirs if there is an error retrieving the home dir

## [0.5.0] - 2018-09-07
### Added
- Add support for passing fully qualified variable id to `RetrieveSecret` API method in v4 mode
- Change signature of `conjurapi.LoadConfig` so it returns an `error` in addition to the
  `conjurapi.Config`
- Fix marshaling of `conjurapi.Config` into YAML.

## [0.4.0] - 2018-08-28
### Added
- Add `Resource`, to fetch a resource by id.
- Add `Resources`, to show all resources, optionally filtered by a `ResourceFilter`.
- Use a separate logrus logger for the API. Control the destination for messages with the environment variable `CONJURAPI_LOG`.
- Add support for `.conjurrc` and `.netrc` in Windows user directories.
- Add support for `conjur.conf` in Windows system directory.

## [0.3.3] - 2018-08-02
### Changed
- Update the tags on `PolicyResponse` so they match the JSON returned by the server.

## [0.3.2] - 2018-07-19
### Added
- Use github.com/sirupsen/logrus for logging.
- When the log level for logrus is set to DebugLevel, show debug information, including:
    - what configuration information is contained in each of the locations (e.g. the environment, config files, etc), as well as the final configuration
    -  HTTP request sent to, and the responses received from, the Conjur server
- Make `CONJUR_VERSION` an alias for `CONJUR_MAJOR_VERSION` to match other client libraries.

## [0.3.0] - 2018-01-09
### Added
- Adds new API methods `RotateAPIKey` and `CheckPermission`.
- Provides API methods that return secret data as an `io.ReadCloser` rather than of `[]byte`. This way, the API client gets the only copy of the secret data and can handle it however she sees fit.
- Loading a policy requires `PolicyMode` argument.
- Loading a policy returns `PolicyResponse`.

## [0.2.0] - 2018-01-08
### Added
- Adds support for structured error responses from the Conjur v5 server, using the struct `conjurapi.ConjurError`. This is a backwards incompatible change.
- All API methods accept fully qualified object ids in v5 mode. This is a backwards compatible bug fix.
- API methods which do not work in v4 mode return an appropriate error message. This is a backwards compatible bug fix.

## [0.1.0] - 2017-11-21
### Added
- Initial version

[Unreleased]: https://github.com/cyberark/conjur-api-go/compare/v0.16.2...HEAD
[0.16.2]: https://github.com/cyberark/conjur-api-go/compare/v0.16.1...v0.16.2
[0.16.1]: https://github.com/cyberark/conjur-api-go/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/cyberark/conjur-api-go/compare/v0.15.10...v0.16.0
[0.15.10]: https://github.com/cyberark/conjur-api-go/compare/v0.15.9...v0.15.10
[0.15.9]: https://github.com/cyberark/conjur-api-go/compare/v0.15.8...v0.15.9
[0.15.8]: https://github.com/cyberark/conjur-api-go/compare/v0.15.7...v0.15.8
[0.15.7]: https://github.com/cyberark/conjur-api-go/compare/v0.15.6...v0.15.7
[0.15.6]: https://github.com/cyberark/conjur-api-go/compare/v0.15.5...v0.15.6
[0.15.5]: https://github.com/cyberark/conjur-api-go/compare/v0.15.4...v0.15.5
[0.15.4]: https://github.com/cyberark/conjur-api-go/compare/v0.15.3...v0.15.4
[0.15.3]: https://github.com/cyberark/conjur-api-go/compare/v0.15.2...v0.15.3
[0.15.2]: https://github.com/cyberark/conjur-api-go/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/cyberark/conjur-api-go/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/cyberark/conjur-api-go/compare/v0.14.1...v0.15.0
[0.14.0]: https://github.com/cyberark/conjur-api-go/compare/v0.13.19...v0.14.0
[0.13.19]: https://github.com/cyberark/conjur-api-go/compare/v0.13.18...v0.13.19
[0.13.18]: https://github.com/cyberark/conjur-api-go/compare/v0.13.16...v0.13.18
[0.13.16]: https://github.com/cyberark/conjur-api-go/compare/v0.13.15...v0.13.16
[0.13.15]: https://github.com/cyberark/conjur-api-go/compare/v0.13.14...v0.13.15
[0.13.14]: https://github.com/cyberark/conjur-api-go/compare/v0.13.13...v0.13.14
[0.13.13]: https://github.com/cyberark/conjur-api-go/compare/v0.13.12...v0.13.13
[0.13.12]: https://github.com/cyberark/conjur-api-go/compare/v0.13.11...v0.13.12
[0.13.11]: https://github.com/cyberark/conjur-api-go/compare/v0.13.10...v0.13.10
[0.13.10]: https://github.com/cyberark/conjur-api-go/compare/v0.13.9...v0.13.10
[0.13.9]: https://github.com/cyberark/conjur-api-go/compare/v0.13.8...v0.13.9
[0.13.8]: https://github.com/cyberark/conjur-api-go/compare/v0.13.7...v0.13.8
[0.13.7]: https://github.com/cyberark/conjur-api-go/compare/v0.13.6...v0.13.7
[0.13.6]: https://github.com/cyberark/conjur-api-go/compare/v0.13.5...v0.13.6
[0.13.5]: https://github.com/cyberark/conjur-api-go/compare/v0.13.4...v0.13.5
[0.13.4]: https://github.com/cyberark/conjur-api-go/compare/v0.13.3...v0.13.4
[0.13.3]: https://github.com/cyberark/conjur-api-go/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/cyberark/conjur-api-go/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/cyberark/conjur-api-go/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/cyberark/conjur-api-go/compare/v0.12.15...v0.13.0
[0.12.15]: https://github.com/cyberark/conjur-api-go/compare/v0.12.14...v0.12.15
[0.12.14]: https://github.com/cyberark/conjur-api-go/compare/v0.12.13...v0.12.14
[0.12.13]: https://github.com/cyberark/conjur-api-go/compare/v0.12.12...v0.12.13
[0.12.12]: https://github.com/cyberark/conjur-api-go/compare/v0.12.11...v0.12.12
[0.12.11]: https://github.com/cyberark/conjur-api-go/compare/v0.12.10...v0.12.11
[0.12.10]: https://github.com/cyberark/conjur-api-go/compare/v0.12.9...v0.12.10
[0.12.9]: https://github.com/cyberark/conjur-api-go/compare/v0.12.8...v0.12.9
[0.12.8]: https://github.com/cyberark/conjur-api-go/compare/v0.12.7...v0.12.8
[0.12.6]: https://github.com/cyberark/conjur-api-go/compare/v0.12.5...v0.12.6
[0.12.5]: https://github.com/cyberark/conjur-api-go/compare/v0.12.4...v0.12.5
[0.12.4]: https://github.com/cyberark/conjur-api-go/compare/v0.12.3...v0.12.4
[0.12.3]: https://github.com/cyberark/conjur-api-go/compare/v0.12.2...v0.12.3
[0.12.2]: https://github.com/cyberark/conjur-api-go/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/cyberark/conjur-api-go/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/cyberark/conjur-api-go/compare/v0.11.4...v0.12.0
[0.11.4]: https://github.com/cyberark/conjur-api-go/compare/v0.11.2...v0.11.4
[0.11.2]: https://github.com/cyberark/conjur-api-go/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/cyberark/conjur-api-go/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/cyberark/conjur-api-go/compare/v0.10.2...v0.11.0
[0.10.2]: https://github.com/cyberark/conjur-api-go/compare/v0.10.1...v0.10.2
[0.10.1]: https://github.com/cyberark/conjur-api-go/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/cyberark/conjur-api-go/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/cyberark/conjur-api-go/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/cyberark/conjur-api-go/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/cyberark/conjur-api-go/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/cyberark/conjur-api-go/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/cyberark/conjur-api-go/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/cyberark/conjur-api-go/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/cyberark/conjur-api-go/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/cyberark/conjur-api-go/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/cyberark/conjur-api-go/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/cyberark/conjur-api-go/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/cyberark/conjur-api-go/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/cyberark/conjur-api-go/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/cyberark/conjur-api-go/compare/v0.3.0...v0.3.2
[0.3.0]: https://github.com/cyberark/conjur-api-go/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/cyberark/conjur-api-go/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/cyberark/conjur-api-go/releases/tag/v0.1.0
