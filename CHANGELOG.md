# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Breaking change.** Reject null or repeated authorization payload fields.
  Send `result` only for success and `error` only for failure. Decode the
  status and payload together with the item index and ID in a single pass.
- **Breaking change.** Reject padded, non-ASCII and control-containing
  upload tokens before transport. Pass the server-issued token exactly,
  without surrounding whitespace. Internal ASCII spaces remain valid.
  This keeps header normalization from changing the value used for redaction.

### Fixed

- **Breaking change.** Reject blank policy and schema hashes, brief Allow policy IDs, and detailed
  permit Cedar IDs. Supply nonblank metadata in servers and test fixtures.
- Reject invalid UTF-8 in successful JSON and OpenAPI responses before
  decoding identifiers. Send valid UTF-8 from servers and proxies.
- Require a hostname even when a port is present. Avoid echoing malformed
  base URLs in configuration errors.

## [0.5.0] - 2026-12-16

### Breaking changes

- Raise the minimum Go toolchain to 1.26.12. On the Go 1.27 line, use 1.27.5
  or later. Rebuild applications to pick up the standard library security fixes.

### Changed

- Update govulncheck to v1.11.0 and verify the current contract against
  the REST 0.4.0 image by digest. The module still uses only the standard library.

## [0.4.0] - 2026-11-25

### Changed

- Verify the module against the immutable REST 0.3.0 image.

### Security

- Raise the minimum Go version to 1.26.11 for the net/http fix in GO-2026-6859.
  Go 1.27 users must update to 1.27.4 or later and rebuild their binaries.

## [0.3.1] - 2026-10-03

### Changed

- Verify the unchanged client API and JSON contract against REST 0.2.0 with
  Core/Bundle 0.3.0 using an immutable release image.
- Review current toolchain and Action releases and audit the standard-library-only
  module with govulncheck. Go 1.25.13 remains the minimum.

## [0.3.0] - 2026-09-06

### Breaking changes

- Target REST 0.1.0 with complete policy/label versions and current status fields.
  Omitted version fields no longer default to nil or zero. Reject null, negative,
  fractional, boolean, string, and overflowing generation values.
- Remove `Client.Health`; use `Live` or `Ready`. Require object metadata sources
  and explicit batch limits. Zero is a real limit, not an unlimited fallback.
- Use a required value for `PoliciesMetadata.Schema` and the distinct
  `SchemaVersion` type for optional schema revisions in `VersionInfo`.
- Verify the immutable REST 0.1.0 release image instead of historical server
  versions. Migrate label rules to declared targets and bundle format 2; rebuild
  and re-sign archives. See [MIGRATION.md](MIGRATION.md).
- Preserve complete batch version coherence, including label identifiers by
  string value and engine generation.

## [0.2.0] - 2026-09-03

### Added

- Add `RequestBuilder` and `RequestInput` construction boundaries that return validated `Request`
  values and aggregate independent field failures in `RequestBuildError`.
- Add `UserInGroups` for concise multi-group user construction, with composable membership options.
- Add a digest-pinned Treetop REST v0.0.15 container E2E test covering authenticated status,
  uploads, multi-group authorization, and user-policy listing.
- Add `govulncheck` to CI so reachable dependency and standard-library vulnerabilities fail builds.
- Add authorization request encoding benchmarks for single, medium, and maximum-default batches.

### Changed

- **Breaking:** raise the minimum Go version from 1.23 to 1.25.13 so the client's reachable HTTP,
  TLS, X.509, URL, ASN.1, and PEM paths include current standard-library security fixes. Users must
  upgrade their Go toolchain before adopting this client line.
- **Breaking:** change `NewResource` to accept a qualified entity-type string directly. Callers
  with an existing `EntityType` must use `NewResourceWithType`.
- Make `UserWithGroups`, `UserWithGroupNames`, and `UserInGroups` additive so membership options
  compose in declaration order.
- Match `DefaultRequestLimits` to the server's 1,024-item default batch limit and retain the
  unknown batch limit only when decoding legacy status responses.
- Encode validated authorization requests through plain wire values to avoid repeated nested
  validation and JSON marshaling work, and stream raw string uploads without a `[]byte` copy.
- Preserve caller-supplied HTTP/2 transport preferences and escaped base URL path prefixes.
- Reject all Cedar reserved words in namespace segments and resource entity types.

### Fixed

- Encode empty Cedar sets as JSON arrays and reject missing or null attribute values.
- Require namespace and group arrays when decoding request-domain JSON.
- Reject successful structured responses that omit required Treetop fields or contain inconsistent
  metadata, status, download, or user-policy shapes.
- Extend custom TLS root pools instead of replacing them with the system pool.

### Security

- Redact overlapping access and upload tokens in longest-match order and redact tokens reflected in
  both API error messages and codes.

## [0.1.0] - 2026-09-03

### Added

- Add a versioned compatibility matrix covering the client release line, targeted Treetop REST
  contract, and minimum supported Go version.

### Changed

- **Breaking:** make authorization request-domain values opaque and immutable, introduce validated
  `Namespace` and `EntityType` values, require `EntityType` in `NewResource`, and require
  `Namespace` in namespace options and filters. Callers must use `NewNamespace`, `ParseNamespace`,
  `NewEntityType`, `GroupWithNamespace`, `UserWithNamespace`, `ActionWithNamespace`, and the
  request-domain accessor methods instead of struct fields.
- **Breaking:** make `SingleAuthorizeRequest` return `(*AuthorizeRequest, error)` so invalid zero
  request values cannot bypass construction-time validation.

### Security

- Prevent post-construction mutation of group memberships, resource attributes, authorization
  context, and batch items by returning defensive copies from request-domain accessors.

## [0.0.1] - 2026-09-03

### Added

- Add the initial typed Go client for every Treetop REST v0.0.15 application and operational
  endpoint.
- Add validated authorization request constructors, typed attribute values, brief and detailed
  batch responses, and response consistency checks.
- Add bounded request and response handling, context-aware calls, pooled transport configuration,
  redirect denial, TLS customization, and typed errors.
- Add redacted access and upload tokens, secure-transport enforcement, and a separate `Uploader`
  capability for policy, schema, and atomic bundle uploads.
- Add unit, wire-contract, HTTP hardening, and package example tests.

### Security

- Refuse credentials over remote plaintext HTTP by default, omit access credentials from public
  probes and OpenAPI retrieval, deny redirects, and redact reflected credentials from API errors.

[Unreleased]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.3.1...v0.4.0
[0.2.0]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.0.1...v0.1.0
[0.0.1]: https://github.com/treetop-policy-engine/treetop-client-go/releases/tag/v0.0.1

[0.3.0]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.2.0...v0.3.0

[0.3.1]: https://github.com/treetop-policy-engine/treetop-client-go/compare/v0.3.0...v0.3.1
