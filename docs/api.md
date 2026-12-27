# API and wire reference

Treetop application endpoints are rooted at `/api/v1`. Operational endpoints are relative to the
configured base URL path.

The client targets REST 0.4.0. `PolicyVersion` requires `hash`, `loaded_at`,
nullable `label_set`, and unsigned 64-bit `generation`. Omitted fields and null
generations are invalid. Brief and detailed batch items must agree on every
version field. Schema revisions use the distinct `SchemaVersion` type with
required `hash` and `loaded_at`. REST and Core version strings report package
versions without Git descriptions or a `v` prefix.

Upload tokens must contain nonempty printable ASCII without leading or
trailing whitespace. The client rejects invalid tokens before sending a request.

## Endpoint mapping

| Method | Path | Go method | Result |
| --- | --- | --- | --- |
| GET | `/livez` | `Client.Live` | error only |
| GET | `/readyz` | `Client.Ready` | bool; 503 maps to false |
| GET | `/openapi.json` | `Client.OpenAPI` | validated `json.RawMessage` |
| GET | `/api/v1/version` | `Client.Version` | `VersionInfo` |
| GET | `/api/v1/status` | `Client.Status` | `StatusResponse` |
| POST | `/api/v1/authorize?detail=brief` | `Client.Authorize` | `AuthorizeBriefResponse` |
| POST | `/api/v1/authorize?detail=full` | `Client.AuthorizeDetailed` | `AuthorizeDetailedResponse` |
| GET | `/api/v1/policies` | `Client.Policies` | `PoliciesDownload` |
| GET | `/api/v1/policies?format=raw` | `Client.PoliciesText` | string |
| POST | `/api/v1/policies` | `Uploader.UploadPolicies*` | `PoliciesMetadata` |
| POST | `/api/v1/bundle` | `Uploader.UploadBundle` | `PoliciesMetadata` |
| GET | `/api/v1/schema` | `Client.Schema` | `SchemaDownload` |
| GET | `/api/v1/schema?format=raw` | `Client.SchemaText` | string |
| POST | `/api/v1/schema` | `Uploader.UploadSchema*` | `PoliciesMetadata` |
| GET | `/api/v1/policies/{user}` | `Client.UserPolicies` | `UserPolicies` |
| GET | `/api/v1/policies/{user}?format=raw` | `Client.UserPoliciesText` | string |
| GET | `/metrics` | `Client.Metrics` | string |

All methods take `context.Context` first. `Client` and `Uploader` are safe for concurrent use.

## Headers and credential boundaries

| Header | Sent to | Source |
| --- | --- | --- |
| `Authorization: Bearer ...` | `/api/v1/**` and `/metrics` | `WithAccessToken` |
| `X-Upload-Token` | policy, schema, and bundle POSTs | `Client.Uploader` |
| `x-correlation-id` | every request | `WithCorrelationID` or clone override |
| `User-Agent` | every request | default or `WithUserAgent` |

The default and custom-client paths deny redirects. Tokens are refused over non-loopback HTTP
unless the corresponding danger-prefixed option is supplied.

## Authorization request

`Principal` uses an externally tagged `User` or `Group` object. An `AuthRequest` flattens the
principal, action, and resource fields beside its optional ID and context:

```json
{
  "requests": [
    {
      "id": "check-1",
      "context": {
        "env": { "type": "String", "value": "prod" }
      },
      "principal": {
        "User": {
          "id": "alice",
          "namespace": ["MyApp"],
          "groups": [{ "id": "admins", "namespace": [] }]
        }
      },
      "action": { "id": "view", "namespace": [] },
      "resource": {
        "kind": "Document",
        "id": "doc-42",
        "attrs": {
          "owner": { "type": "String", "value": "alice" }
        }
      }
    }
  ]
}
```

Attribute values use adjacent `type` and `value` tags:

| Type | Go constructor | JSON value |
| --- | --- | --- |
| `String` | `StringValue` | string |
| `Bool` | `BoolValue` | boolean |
| `Long` | `LongValue` | signed 64-bit integer |
| `Ip` | `IPValue` | validated IP address or CIDR string |
| `Set` | `SetValue` | nested array of attribute values |

Attribute `value` fields must be present and non-null. `SetValue()` encodes an empty Cedar set as
`[]`, never `null`. User, group, and action namespace arrays are required on the wire, as is the
user `groups` array even when it is empty.

The request-domain types have private representations and can only be populated through validated
constructors or validated JSON decoding. `Namespace` stores an immutable Cedar namespace and
`EntityType` stores an immutable qualified resource type. Slice and map accessors return copies so
callers cannot mutate a previously validated request. Requests are still validated immediately
before transport as defense in depth.

`RequestBuilder` and `RequestInput` are raw construction boundaries. They hold ordinary input
representations, but `Build` and `NewRequestFrom` return only validated `Request` values. A
`RequestBuildError` can contain independent principal, action, and resource failures and supports
multi-error traversal through `errors.Is` and `errors.As`. Client authorization methods do not
accept builders or input specs.

`NewResource` accepts a qualified entity-type string and validates it internally.
`NewResourceWithType` retains the typed composition path for callers that already have an
`EntityType`.

## Authorization response

Brief responses contain one ordered result per submitted request:

```json
{
  "results": [
    {
      "index": 0,
      "id": "check-1",
      "status": "success",
      "result": {
        "decision": "Allow",
        "policy_id": "policy0",
        "version": {
          "hash": "c82d1168...",
          "loaded_at": "2026-09-03T07:00:00Z"
        }
      }
    }
  ],
  "version": {
    "hash": "c82d1168...",
    "loaded_at": "2026-09-03T07:00:00Z"
  },
  "successful": 1,
  "failed": 0
}
```

A failed item uses `{"status":"failed","error":"..."}`. Detailed success results replace
`policy_id` with a `policy` array of `PermitPolicy` values. The client verifies counts, positions,
IDs, per-result policy versions, known decisions, and matching-policy consistency before returning
either response form.
A successful item must omit `error`. A failed item must omit `result`.
Each payload must appear exactly once and cannot be null.

## User-policy query

`UserInGroups("admins", "operators")` adds multiple global group memberships when constructing a
user. Use `UserWithGroups` for namespace-qualified `Group` values. Membership options append in
option order.

`FilterNamespaces` accepts validated `Namespace` values and emits repeated `namespaces[]` query
values. The global namespace is not a meaningful filter and is rejected. `FilterGroups` emits
repeated `groups[]` values. These filters affect policy listing; they do not construct a `User`.
The user ID is encoded as exactly one URL path segment, including spaces and slashes.

## Metadata

`MetadataSource` requires the object `{"url":"https://..."}` with no extra fields.
Unknown `PolicyMatchReason` and `RequestContextFallbackReason` values remain
accessible. Structured responses require current objects and arrays, including
schema metadata, request limits, and context capabilities. Missing fields are
errors. `DefaultRequestLimits` uses 1,024 batch items, 16 KiB, depth 8, and 64 keys.
An explicit zero batch limit rejects nonempty batches; it never means unlimited.
`PoliciesMetadata.Bundle` carries format 2 atomic-bundle metadata when present.

## Errors and limits

Server errors have this shape. Nonconforming error bodies remain bounded and redacted diagnostic errors:

```json
{
  "error": "Human-readable message",
  "code": "machine_readable_code",
  "details": { "line": 3, "column": 9 }
}
```

Non-2xx responses become `APIError`; reflected access and upload tokens are redacted from both its
message and code. The successful body limit defaults to 16 MiB and the error body limit is fixed at
64 KiB. JSON and raw request bodies default to 16 MiB. Successful JSON and text responses must be valid UTF-8. An
oversized or structurally inconsistent response is never returned as a successful result.
