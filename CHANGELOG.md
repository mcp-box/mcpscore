# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.40.0] - 2026-12-30

mcpscore now tells you how much of an agent's context your tool list takes.
Two new LOW recommendations count in the score, so scores can move: each adds
a point to the maximum, and to the score when the server passes. Servers that
list their tools but refuse `server/discover` until you sign in no longer fail
checks for it; their audit is now partial, so `--fail-under` fails until you
pass a credential. Descriptions that mention a code API such as `Bun.serve`
no longer fail a HIGH check.

### Added

- **See what your tool list costs an agent.** The report names the size of
  the tool list in characters, a rough token range and the five heaviest
  tools, in one CLI line and the new `catalog_cost` field. It counts what a model is given: tool
  names, descriptions and input schemas. These facts are not scored.
- **Two recommendations for long tool lists**, in the `client-compat` group,
  both LOW: `client_catalog_size` fails above 25,000 characters (about 10,000
  tokens on current Claude models), and `client_tool_count` fails above 20 tools. They follow advice
  from Anthropic and OpenAI and are not MCP requirements. Turn them off in
  `mcpscore.toml`.

### Changed

- The MCP Python SDK is upgraded to `mcp` 2.4.1 (from 2.4.0). Scores are
  unchanged.
- Dependencies refreshed: httpx2 2.18.4, anyio 4.17.0 and sse-starlette 5.0.1.

### Fixed

- **A refused `server/discover` no longer fails a server.** When a modern-only
  server lists its tools to anyone but asks for a credential on
  `server/discover`, checks on its capabilities and instructions are now
  skipped, and the audit is partial. They used to fail, two of them CRITICAL.
  The same checks are skipped when `server/discover` was rate-limited.
- **The server's name and version are read from `tools/list`** when
  `server/discover` does not give them. The 2026-07-28 revision puts them on
  every response.
- **`catalog_cross_tool_directives` no longer takes a code API for another
  server's tool.** A description that says to call `Bun.serve` or
  `KeyChain.choosePrivateKeyAlias` passes. A name called a tool ("the
  `Gmail.send` tool") still fails when the server does not list it.

## [1.39.0] - 2026-12-26

Smoke mode can now call your tools with arguments you write down, so tools
that need a real ID or path are checked instead of skipped. Servers that
refuse a listing until you sign in no longer lose points for it, so their
scores can move. If the refused listing is `tools/list`, the audit is now
partial and `--fail-under` fails until you pass a credential. Other scores
are unchanged.

### Added

- **Give smoke mode real arguments for your tools.** A tool that needs an
  existing order ID or a real path refuses the values `--smoke` derives from
  its schema, so its check skipped. List a call that should work under
  `[smoke.arguments.<tool>]` in `mcpscore.toml`, and mcpscore makes it once:
  the new `smoke_sample_arguments` check fails on an error, and the same
  answer is checked against the tool's `outputSchema`. Listing a write tool is
  consent for that one call, without `--call-all`.

### Fixed

- **A listing refused for a credential is skipped, not failed.** Some servers
  open the session to anyone but answer `tools/list`, `resources/list` or
  `prompts/list` with a 401, a 403 or a JSON-RPC error asking for a
  credential. `capability_tools_present`, `capability_resources_present`,
  `capability_prompts_present` and the `pagination_*_invalid_cursor` rules
  failed them for it. Scores can move: a skipped rule leaves both the score
  and the maximum. The CLI names the refused listings, and `listing_errors`
  marks them with `credential_refusal`.
- **When the refused listing is `tools/list`, the audit is partial.** No tool
  was judged, so the score is not comparable to a full audit's, readiness is
  not counted in it, and `--fail-under` fails until you pass a credential
  that can list the tools.
- **A new `httpx2` or `truststore` release can no longer break an install by
  moving a private name.** mcpscore imported a private `httpx2` function at
  startup and changed a private `truststore` attribute on macOS and Windows.
  It now uses only their public API, and requires `truststore` 0.10.5 or
  later, which serializes TLS handshakes itself.

### Changed

- Dependencies refreshed: sse-starlette 4.0.2. The `mcp==2.4.0` pin is
  unchanged.

## [1.38.0] - 2026-12-24

mcpscore now checks a server against limits that Claude and ChatGPT document,
such as the characters Claude Code accepts in input property names. Most
scores move a little. Each new check that applies raises the maximum, and the
score too when the server passes; the one that fails most often is a missing
ChatGPT behavior hint. Servers no longer lose points for list-change
notifications on lists that are empty, and no longer earn points for them.

### Added

- **Client-compatibility rules: six checks for limits Claude and ChatGPT
  document.** A new `client-compat` group reports input property names that
  make Claude Code leave a tool out (MEDIUM). Five LOW recommendations cover
  tool names over 64 characters, tool descriptions and server instructions
  over 4,096 characters, annotated tools that leave out a hint ChatGPT
  requires, and tool UIs that only ChatGPT can find. Scores can move: a
  passed check adds to both the score and the maximum. Turn rules off in
  `mcpscore.toml`.

### Fixed

- In a partial audit, `server_instructions_tool_references` is skipped as
  `insufficient-data` instead of `not-applicable`: the instructions were
  never seen. Scores are unchanged.
- The `listChanged` recommendations for tools, prompts and resources skip as
  `not-applicable` when the server declares the feature but its list is empty.
  SDKs declare features by default, so a tools-only server lost points for
  prompts and resources it does not offer. Scores can move: a skipped rule
  leaves both the score and the maximum.
- When a server answers the SSE fallback with something other than an event
  stream, the CLI prints one line with the cause instead of a Python
  traceback. `-v` still shows the traceback.

### Changed

- Dependencies refreshed: httpx2 and httpcore2 2.18.2, rpds-py 2026.12.2
  where it supports the Python version. The `mcp==2.4.0` pin is unchanged.

## [1.37.0] - 2026-12-20

mcpscore now waits and retries when a server rate-limits the audit, so a
server whose limit lets the audit finish within 150 seconds of waiting gets
the score it would get without a limit.
An audit that rate limiting still cut short says so in a new `throttled`
report field, and `--fail-under` refuses it. Scores of servers without a
rate limit are unchanged.

### Added

- When a server rate-limits the audit (HTTP 429, or 408/503 with a wait it
  names in `Retry-After` or `RateLimit-Reset`), mcpscore waits as asked and
  retries, up to 150 seconds per audit. All requests wait behind one shared
  pause. `--throttle-wait SECONDS` changes the limit; `0` turns waiting off.
  A `--smoke` tool call is never sent twice.
- A `throttled` field in the JSON report, SARIF and JUnit says what the
  server's rate limiting still left unobserved (probes, listings, skills and
  MCP Apps calls, requests cut off while retrying, and the statuses). The CLI prints a `THROTTLED` score line and a warning, and
  `--fail-under` refuses the score, as it does for a partial audit.
  Previously such an audit could read as a full score, such as 5/5 from one
  check.

### Changed

- The MCP Python SDK is upgraded to `mcp` 2.4.0 (from 2.3.0). Scores are
  unchanged.
- Dependencies refreshed: markdown-it-py 4.4.0, opentelemetry-api 1.46.2,
  python-multipart 0.0.37, PyYAML 6.0.5, sse-starlette 4.0.1, starlette
  1.11.2 and uvicorn 0.58.0. `mcp==2.4.0` is the latest SDK.

### Fixed

- A server's own JSON-RPC error with code -32000 or -32001 now counts as its
  answer, not as a dropped connection or a timeout. Those codes are in the
  server-defined range, and only the SDK's own error types mean that no
  answer arrived. `--smoke` no longer fails such a rejection as a crash or a
  hang, and an Agent Skills listing refused with -32000 is reported as the
  server's error. The reverse holds too: a call answered with HTTP 202, an
  unfollowed redirect, or a body that is not JSON-RPC is no longer counted as
  the server rejecting it.

- `--oauth` no longer prints an SDK deprecation warning when the server
  names no scope. The sign-in still requests every scope the authorization
  server lists, as before.

## [1.36.0] - 2026-12-13

Four rules are new. Servers whose tools declare no `outputSchema` now fail
`tools_output_schema_present`, a LOW recommendation, and score a little
lower; servers that declare one gain a point. The other three
rules apply to few servers: payment tools that claim to be read-only,
idempotent payment and send tools that take no idempotency key, and Agent
Skills listings with two skills of the same name. Two fixes stop
`catalog_cross_tool_directives` failing a server for naming its own tools
and keep arbitrary text out of the reported negotiated version.

### Added

- `skills_names_unique` (LOW): a server that publishes Agent Skills fails
  when two skills in its listing share a name. The Skills extension says
  names SHOULD be unique within a server's listing (§Names); one skill
  listed under two spellings of its URI is not a collision, and an
  incomplete listing is not judged.
- `tools_output_schema_present` (LOW, an optional quality recommendation):
  lists the tools that declare no `outputSchema`. The schema is optional
  (Tools §Output Schema), but it gives clients the type of a tool's
  structured result, which clients that run code against tool results
  depend on. Applies from 2025-06-18, when the field was added.
- `tools_annotations_money_declared` (MEDIUM): a tool whose name says it
  moves money (`charge_card`, `refund_payment`, `create_payout`,
  `transfer_funds`) fails when it declares `readOnlyHint: true`. Preparing a
  payment (`draft_payment`, `quote_transfer`), reading money data
  (`list_charges`) and money words used as nouns (`pay_period`,
  `create_payment_link`) are not judged.
- `tools_annotations_idempotency_key` (LOW, an optional quality
  recommendation): a payment or send tool (`send_message`,
  `create_signature_request`) that declares `idempotentHint: true` should
  take an idempotency-key input, since a client may retry it after a timeout.

### Fixed

- The negotiated version of a modern server is now the newest `YYYY-MM-DD`
  identifier in its `supportedVersions`; any other entry is ignored, so a
  server can no longer put arbitrary text in the report's
  `negotiated_version`. `readiness_2026_supported_versions` fails when an
  entry is not a `YYYY-MM-DD` identifier (MCP Versioning).
- `catalog_cross_tool_directives` no longer fails a server for "try using
  other tools like `search_files`" when every tool the sentence names is one
  the server lists. "Other tools" with no names, or naming a tool the server
  does not list, still fails.

### Documentation

- The GitHub Action page's local-server and smoke examples pin both actions
  to commit SHAs, check out with `persist-credentials: false`, set
  `timeout-minutes` and say to run pull request code on GitHub-hosted
  runners only.

### Changed

- Dependencies refreshed: cryptography 51.0.1, httpx2 and httpcore2 2.18.1,
  idna 3.22, opentelemetry-api 1.46.1, sse-starlette 3.7.3 and uvicorn
  0.56.0. The `mcp==2.3.0` pin is unchanged; it is the latest SDK.

## [1.35.0] - 2026-12-02

mcpscore now fits CI test reports and severity gates. `--junit FILE` writes
the audit as JUnit XML, so GitLab, Jenkins and Azure list each rule as a test
case, and `--fail-on high` fails the build on a failed HIGH or CRITICAL rule
whatever the score; every run lists those rules as "Blocking failures" above
the score. Servers that answer with their own -32001 error are no longer
reported as timing out. No rule was added; the only scores that can move are
those of servers that answer with -32001, whose Skills and Apps checks are
now judged instead of skipped.

### Added

- `--fail-on SEVERITY` exits 3 when any failed rule counted in the score is
  at or above `critical`, `high`, `medium` or `low`, whatever the score, so
  a server that clears `--fail-under` with a failed HIGH rule still fails
  the build. It is the flag form of `[gate] fail_on` and works with or
  without a configuration file. A partial audit is judged on the checks
  that ran, and the gate line says so; `[gate] fail_on` now says so too,
  and warns when it passes on a partial audit.
- Every run lists its failed HIGH and CRITICAL rules in a "Blocking
  failures" block above the score line, and `--json` carries them as
  `blocking_failures` (rule id, name and severity, most severe first). Only
  rules counted in the score are listed.
- `--junit FILE` writes the audit as JUnit XML, so GitLab, Jenkins, Azure
  Pipelines and GitHub test-report actions list each rule as a test case.
  Each rule group is a test suite; a failed rule is a failure typed by its
  severity, with the message, suggested fix, basis and docs link; a skipped
  rule is skipped with the reason. A failed readiness rule that the score
  does not count is skipped with its finding. `--smoke` checks are a `smoke`
  suite. Every suite carries the target, score and percentage as properties.
  `-` writes to stdout. Like `--sarif`, the file never shows a URL's
  credentials or a command's arguments, and it is written before the gates
  run.

### Changed

- Dependencies refreshed: `cryptography` 51.0.0, `httpx2` and `httpcore2`
  2.17.0, `opentelemetry-api` 1.45.3, `sse-starlette` 3.7.1 and `uvicorn`
  0.55.0. The `mcp` pin stays at 2.3.0, the latest release.
- SARIF rule descriptions of readiness rules now name the SEP they check,
  as other rules name their spec section.

### Fixed

- A server that answers with its own JSON-RPC error -32001, such as
  "Unauthorized" or "discovery failed", is no longer reported as timing out.
  The MCP SDK uses the same code when a request gets no answer, so a listing
  refused this way read "timed out before a catalog page was collected", and
  skills and Apps checks skipped as if the server never answered. Only the
  SDK's own timeout counts as one now. A refused listing names the error code
  and, when there is one, the HTTP status ("returned JSON-RPC error -32001
  with HTTP 422"); the capability check still fails. Skills and Apps checks
  judge the error as the server's answer, unless it refuses a credential
  ("X-API-Key header is required"), which skips them like a 401. Smoke mode
  counts the tool as answered.

## [1.34.1] - 2026-11-20

A rate limiter in front of a server no longer decides its checks. Servers
that answered some audit requests with 408, 429 or 503 used to fail checks
they would pass, and occasionally pass checks they would fail; those checks
are now skipped as "could not verify". Scores of servers that were not
throttled do not move.

### Fixed

- A rate limiter no longer decides check results. When a probe request is
  answered with 408, 429 or 503, often plain text from a limiter in front of
  the MCP handler, the probe is now "could not verify" and its checks are
  skipped. This includes the invalid-cursor checks that run over a legacy
  session, where a 429 used to read as JSON-RPC error -32603. Before, such
  an answer failed checks that expect an answer (the
  invalid-cursor, unknown-method and header checks among them) and passed
  checks that expect a rejection, such as invalid-request and notification
  handling. Other 5xx answers are still judged: a 500 on bad input can be a
  real server bug. Skill checks now also treat a 408 as throttled.

### Changed

- Dependencies refreshed: pydantic 2.14.4 (pydantic-core 2.50.5). The `mcp`
  pin stays at 2.3.0, the latest release.

## [1.34.0] - 2026-11-18

API-key servers that refuse an anonymous request with a JSON-RPC error
instead of a 401 now get a partial audit and the name of the header to pass,
where they used to be called unreachable. Servers that advertise the Tasks
extension get four new checks; servers without it are not affected, and other
scores do not move. A rule that hits an internal error is now skipped instead
of aborting the audit.

### Added

- Servers that refuse a stranger with a JSON-RPC error naming a credential
  (often HTTP 200 and `-32001`, "X-API-Key header is required.") instead of
  a 401 are now recognised as gated. They get a partial audit instead of
  "Error connecting", the message names the header to pass with `--header`,
  and checks the refusal answered are skipped instead of failed. The new
  unscored `credential_challenge` report field records the refusal.
- A rejected credential in any credential header (`Authorization`, or a name
  with api-key, token, auth or secret, such as `X-API-Key`) now reports
  "Server rejected the provided credentials". The report's `authenticated`
  flag still counts `Authorization` only.
- Four rules for servers whose `server/discover` advertises the Tasks
  extension (`io.modelcontextprotocol/tasks`, SEP-2663). mcpscore asks about
  a task ID no server issued, so no real task is touched:
  `tasks_get_unknown_rejected` (MEDIUM, `tasks/get` answers `-32602`),
  `tasks_undeclared_client_rejected` (LOW, a client that did not declare the
  extension gets `-32021`), `tasks_result_method_removed` (LOW, the
  2025-11-25 `tasks/result` answers `-32601`) and
  `tasks_legacy_capability_removed` (LOW, no 2025-11-25 `tasks` capability
  next to the extension). A request refused for another reason, such as
  sign-in, is not judged. Servers without the extension are not affected.

### Changed

- A credential refusal sent as a JSON-RPC error now counts as refusing a
  token the same way a 401 does. `auth_token_not_in_query` can therefore fail
  a server that serves `?token=` and refuses the request without it with
  HTTP 200 and such an error; it used to skip it.
- Dependencies refreshed: `httpx2` and `httpcore2` 2.16.2, `python-multipart`
  0.0.34. The `mcp==2.3.0` pin is already the latest SDK.

### Fixed

- A rule that hits an internal error no longer aborts the whole audit. The
  rule is listed in `skipped_rules` with the new reason `rule-error` and
  counts toward neither the score nor the maximum; every other rule still
  runs and the report is produced.
- A stateless `tools/list` response nested deeper than 201 JSON levels is now
  rejected as an invalid catalog, as the session's parser already rejects it,
  instead of crashing the audit. The tools capability check reports it.

## [1.33.0] - 2026-11-11

A new readiness check asks servers to reject a request whose
`MCP-Protocol-Version` header contradicts the protocol version in its body,
so modern-lifecycle servers that route on the header alone lose a few points.
Audits also stay safe against hostile servers: every probe and every session
answer is now read within a byte limit and a deadline, so a body that never
ends or inflates cannot hang or exhaust an audit, and an answer that was not
read never fails a check.

### Added

- New readiness rule `readiness_2026_protocol_version_header_mismatch_rejected`
  (LOW, like the other header-validation rules): a server must reject a request whose `MCP-Protocol-Version`
  header names a different revision than the body's `_meta` protocol
  version, with HTTP 400 and `-32020` (HeaderMismatch), as Streamable HTTP
  §Protocol Version Header requires in 2026-07-28. Dual-era servers that
  pick a code path from the header alone answer such a request as a legacy
  one instead; the rule judges them too.

### Fixed

- A server can no longer stall an audit or make it buffer an unbounded
  answer. Every sessionless probe request, and every well-known metadata
  document fetched from a host the server names, is now read up to a byte
  cap and within one deadline, asks for an uncompressed body, and never
  inflates a compressed one. Before, about twenty probes read the whole
  answer with only a per-read timeout: a body that never ended, a small
  compressed body that inflated to gigabytes, or a stream kept open with
  heartbeats could hang the CLI or exhaust memory. Each probe also has an
  overall deadline, past which it is reported as an error instead of
  holding up the audit. An answer that was not read (compressed although
  an uncompressed body was requested, or over the cap) is a probe error,
  so the checks that depend on it skip instead of failing the server. An
  answer sent on a stream that the server then leaves open is now read
  instead of timing out.
- The MCP session (`initialize`, the catalog listings, resource reads and
  other session calls) now reads each JSON answer up to 8 MiB, counted after
  decompression, so a body that never ends or a small compressed one that
  inflates can no longer exhaust memory. Compressed answers within the limit
  are still read. An answer over the limit is reported as not read: a
  handshake answer leaves the server unreachable with that reason, a listing
  is recorded as incomplete and the capability check skips, and a resource
  read counts as unobserved. None of them fails a check.

### Changed

- Dependencies refreshed: `markdown-it-py` 4.2.0 → 4.3.0; the `mcp==2.3.0`
  pin is the latest SDK.

## [1.32.0] - 2026-11-10

Audits now say whether a server supports enterprise-managed authorization
(Cross-App Access), where an organization's identity provider grants
access instead of a per-user consent screen. It is reported as a fact
beside the score and moves no one's score.

### Added

- Reports say whether a server's authorization server advertises
  enterprise-managed authorization (the ID-JAG grant profile, MCP
  Enterprise-Managed Authorization §6), in a new `enterprise_managed_auth`
  block and one CLI line. It is not scored. When the profile is listed
  without the `jwt-bearer` grant type that draft-ietf-oauth-identity-assertion-authz-grant
  §7.2 requires alongside it, the CLI warns and the block's `issue` says so.

### Changed

- Dependencies refreshed: no runtime package moved; the `mcp==2.3.0` pin is
  the latest SDK.

## [1.31.2] - 2026-11-09

Servers that answer `server/discover` without credentials but ask for
sign-in on everything else now get a partial score for their
unauthenticated surface, like other auth-gated servers, instead of a full
score that failed tool and readiness rules on the sign-in challenge. A new
guide shows how to run mcpscore from Claude Code, Codex or another coding
agent with the mcpscore plugin.

### Added

- **"Use from your coding agent" guide** (`docs/coding-agents.mdx`): install
  the mcpscore plugin in Claude Code or Codex, allow
  `Bash(uvx mcpscore@latest:*)`, and have the agent audit your server, fix the
  findings in your code and re-audit.

### Changed

- Dependencies refreshed: sse-starlette 3.7.0. The `mcp==2.3.0` pin is the
  latest SDK.

### Fixed

- **An auth-gated server with an open `server/discover` now gets a partial
  audit.** A server that answered `server/discover` without credentials but
  refused everything else with HTTP 401 or 403 was audited as a fully
  reachable modern-only server, so `capability_tools_present` and up to seven
  `readiness_2026_*` rules failed on the sign-in challenge. These servers now
  get the same partial, unauthenticated-surface audit as other gated
  servers, and a readiness check whose probe was refused at the auth gate is
  skipped as insufficient data instead of failed.

## [1.31.1] - 2026-11-07

Servers that rate-limit the audit, or ask for sign-in before serving a UI
resource or a Skills call, no longer fail `apps_ui_resource_resolves` or
the Skills rules for it. Those reads are now left out of the judgment, so
the affected servers' scores rise. On stateless sessions, a read answered
with another HTTP error, such as a 500, now fails the way it already did on
a regular session, so a few modern-only servers can score lower.

### Changed

- Dependencies refreshed: click 8.5.1, pydantic 2.14.3 (pydantic-core
  2.50.4), typing-inspection 0.4.5. The `mcp==2.3.0` pin is the latest SDK.

### Fixed

- **A rate-limited or sign-in-gated read no longer fails a rule.** When a
  server refused `resources/read` or a Skills call with HTTP 401, 403, 429
  or 503, the audit saw only a JSON-RPC error (the SDK's generic `-32603`,
  or the server's own rate-limit code), and `apps_ui_resource_resolves`
  (and the Skills rules) judged it as the server failing to serve the
  resource. The HTTP status now decides: those reads count as
  unanswered, so the rule judges the reads that did answer, or skips as
  `insufficient-data` when none did. Other HTTP errors still fail, and the
  report now carries their `http_status`.
- On stateless sessions, an HTTP error with no JSON-RPC error in its body
  counted as no answer at all. It is now classified like the same response
  on a regular session: 401/403/429/503 as unanswered, anything else as a
  failed call.
- Failure messages of the MCP Apps resource rules name the `UI resource`
  instead of an empty `catalog item … ""` label.

## [1.31.0] - 2026-11-04

Servers that deliver interactive UIs through the MCP Apps extension now get
six checks in a new `apps` group: well-formed UI metadata, `ui://` pointers
that resolve, and HTML content served with the right MIME type. Servers
without UI metadata skip the group, so their scores do not move. mcpscore
now declares the MCP Apps extension, so servers that show UI tools only to
supporting clients show them to the audit.

### Added

- **MCP Apps rules: six checks for servers that deliver interactive UIs.**
  A server whose tools point at a `ui://` resource (`_meta.ui.resourceUri`)
  now gets a new `apps` group: the UI metadata is well-formed, each pointer
  names a `ui://` URI that `resources/read` returns, and the content is an
  HTML document served as `text/html;profile=mcp-app`. A LOW check flags
  tools that use only the deprecated `_meta["ui/resourceUri"]` key; sending
  both keys passes. Servers without UI metadata skip the group as
  `not-applicable`, so their scores do not move.

### Changed

- **mcpscore now declares the MCP Apps extension** (`io.modelcontextprotocol/ui`)
  in `initialize` and in its stateless `server/discover`, `tools/list` and
  extension requests, as hosts do. A server that registers UI tools only for
  supporting clients now shows them to the audit.
- **Dependencies refreshed**: `anyio` 4.16.0 and `python-multipart` 0.0.33
  (through the MCP SDK). The `mcp==2.3.0` pin is the latest SDK release.

### Fixed

- **A lone surrogate in a skill URI no longer aborts the audit.** URI
  comparison now encodes it as its UTF-8 bytes, so it matches only itself.

## [1.30.0] - 2026-10-31

Two new security checks for `--smoke`: one tests that file tools stay inside
their root, the other that fetch tools reach only the URLs their policy
allows. Both are opt-in, run only against your own server, and never count in
the score, so no score moves. The npm package now needs Node.js 22 or newer.

### Added

- **`smoke_filesystem_boundary`: check that file tools stay in their root.**
  Name your read and write tools in a `[smoke.filesystem]` table and put
  `{mcpscore_fs_root}` in the `--stdio` command. `--smoke` then builds a
  throwaway directory, starts the server with it as the root, and tries
  parent traversal, absolute paths, a sibling sharing the root's prefix,
  symlinks and Windows path forms. A read fails when it returns an outside
  file's content and a write fails when a file changes outside the root. A
  tool that cannot work inside the root first skips every attempt. Never
  counted in the score.
- **`smoke_network_boundary`: check that fetch tools reach only what they
  should.** Name your URL-fetching tool and its policy (`allowlist` or
  `deny-private`) in a `[smoke.network]` table. `--smoke` then starts two
  local HTTP listeners and asks the tool for the denied one directly, as
  `localhost`, `[::1]` and `0.0.0.0`, through encoded IPv4 forms, URL-parser
  confusion and a redirect from the allowed one. A request that reaches the
  denied listener fails the attempt. With `allowlist`, put
  `{mcpscore_allowed_origin}` in the `--stdio` command or an `--env` value,
  and the tool must fetch it first; `deny-private` has no such control, so
  it reports failures only, and a request to either listener counts.
  Nothing outside the machine is contacted. Never counted in the score.

### Changed

- **The npm package needs Node.js 22 or newer.** `engines.node` moves from
  `>=18` to `>=22`; Node.js 18 is end of life. The Python CLI is unchanged.
- **Docs:** Troubleshooting explains which certificates mcpscore trusts: the
  operating system's trust store, or the bundle `SSL_CERT_FILE` /
  `SSL_CERT_DIR` names.
- **Docs:** copy-paste examples pin mcpscore 1.29.1 instead of 1.20.0, and the
  JSON report example on Stability is re-run on 1.29.1. A test now fails when
  a docs example pins a version older than the previous minor release, or
  names a superseded spec revision as the latest.
- **Dependencies refreshed**: `pydantic` 2.14.2, `pydantic-core` 2.50.2 and
  `opentelemetry-api` 1.45.2 (through the MCP SDK). The `mcp==2.3.0` pin is
  the latest SDK release.

## [1.29.1] - 2026-10-27

Documentation-site release: no change to the CLI, the engine or any score.
The "Improve your score" tutorial now matches 1.29.0's output step by step.

### Changed

- **Docs:** "Improve your score" is re-run on 1.29.0. The example tool
  documents its output property, the Origin step also passes the new `Host`
  check, and the remaining-points table explains the loopback-bind rule and
  the SDK's `-32602` answer to an invalid request.
- **Dependencies refreshed.** No runtime package moved; the `mcp==2.3.0` pin
  is the latest SDK release.

## [1.29.0] - 2026-10-26

Eight new rules, 150 in all. Security & Auth gains four: a credential read
from the URL query string (HIGH), `Host` validation and a loopback-only bind
on local servers (MEDIUM), and the RFC 9207 `iss` parameter on 2026-07-28
authorization servers (LOW). Four judge the catalog: input defaults that
their own type rejects (MEDIUM), undocumented output-schema properties,
instructions that name a tool the server doesn't list, and descriptions that
only repeat the tool's name (LOW). Each rule judges only the servers it
applies to, so maximum scores rise by the rules a server qualifies for. Most
servers that publish output schemas lose a point for undocumented
properties, and local servers that accept a foreign `Host` or listen on
every interface score lower. DeepWiki moves from 95/112 to 96/114.

### Added

- **`auth_token_not_in_query` (HIGH): the server does not take its credential
  from the URL's query string.** MCP Authorization §Access Token Usage says
  access tokens MUST NOT be in the URI query string, yet some hosted servers
  document `?token=…` for clients that can't send headers, so the credential
  lands in logs, browser history and shared configurations. When the audited
  URL carries a credential parameter, a new anonymous probe sends the same
  request without it: the rule fails only when that request is refused with
  401/403 while the full URL is served. A server that answers either way
  passes, with a note to drop the parameter from the URL. Other URLs skip as
  not applicable, so no existing score changes.
- **`security_host_header_validation` and `security_local_bind_loopback`
  (MEDIUM): exposure checks for a server audited on a loopback address.**
  The transport spec's Security Warning names DNS rebinding against local
  servers as the threat and says a local server should bind only to
  localhost. The first rule sends an accepted request again with a foreign
  `Host` and passes when it is refused (both official SDKs refuse it by
  default). The second sends the same accepted request to the audited port
  on this machine's network addresses and fails when the server serves it
  there; another program on the port does not count. Both skip any
  target that is not `localhost`, `127.0.0.0/8` or `::1`, so no remote or
  web audit changes; an audit of a local HTTP server gains up to 4 points of
  maximum score.
- **`auth_iss_parameter_supported` (LOW): the authorization server
  advertises the `iss` authorization response parameter.** The 2026-07-28
  revision asks authorization servers to send `iss` (RFC 9207) so a client
  can detect a mix-up attack, and to set
  `authorization_response_iss_parameter_supported` when they do. The rule
  reads that flag from the authorization server metadata the auth rules
  already fetch, for a server behind a login on 2026-07-28 or an unknown
  revision. Such an audit gains 1 point of maximum score; a server whose
  metadata lacks the flag scores it as a miss.
- **`tools_output_properties_documented` (LOW): output schema properties
  carry a description.** The output twin of
  `tools_input_properties_documented`: for every tool with an
  `outputSchema`, each property reached through direct `properties` chains
  needs a nonblank description, because an agent reads an undocumented
  result field without any error and still has to guess what it means. The
  rule judges servers on 2025-06-18 or later where at least one tool
  declares an `outputSchema`; others skip as not applicable. Such an audit
  gains 1 point of maximum score.
- **`tools_input_defaults_match_type` (MEDIUM): each input `default` matches
  the `type`, `enum` or `const` declared beside it.** A Python parameter
  written `limit: int = None` advertises `{"type": "integer", "default":
  null}`, so a client that sends the advertised default gets a validation
  error instead of the default. JSON Schema 2020-12 Validation §9.2
  recommends that a default be valid against its schema; the rule checks
  every `default` in each tool's `inputSchema` against those three sibling
  keywords only, without following `$ref`s or running patterns, so a hostile
  schema cannot stall the audit. Servers whose tools declare no default skip
  as not applicable, and servers whose schemas can't be read skip as
  insufficient data; others gain 2 points of maximum score.
- **`server_instructions_tool_references` (LOW): tools the instructions tell
  the agent to call are listed.** Instructions that name a tool the server
  doesn't list, often left behind by a rename, send the agent after a tool
  that doesn't exist. A name counts only as inline code with an explicit
  tool cue beside it ("call `search`", "the `search` tool", "`search()`"),
  so parameters and field names in backticks are not read as tools. Servers
  whose instructions name no tool this way skip as not applicable; others
  gain 1 point of maximum score.
- **`tools_descriptions_informative` (LOW): a tool description says more
  than the tool's name.** The model picks tools by their descriptions, and
  one that only repeats the name in other casing (`get_user` / "Get user")
  or is template text ("TODO", "description here") gives it nothing to go
  on. The rule reports tool names and a reason only, never the description
  text. Catalogs without any description skip as not applicable; others
  gain 1 point of maximum score.
- **`mcpscore.url_credentials`**: `credential_query_params` and
  `without_credential_params` decide which query parameters carry a
  credential. Names match exactly after normalising (`apiKey`, `api-key`,
  `serviceAPIKey`), never by substring; ambiguous names such as `key` count
  only with a secret-shaped value.

### Fixed

- **`security_origin_validation` judges a server whose answer arrives after
  an SSE priming event.** The control request read only the first `data:`
  line of an SSE answer, so a server that opens its stream with the empty
  priming event the spec recommends skipped as not applicable. The control
  is now read event by event until its response, under one deadline.
- **`catalog_cross_tool_directives` no longer reads backticked code as a tool
  name.** A name in backticks now counts only when it uses the characters MCP
  allows in tool names (letters, digits, `_`, `-`, `.`, plus `/` for a client
  namespace), so an AWS action such as `` `iam:CreateRole` `` or a URL after
  "call" is code, not an unlisted tool. Servers whose catalog text only
  named such code now pass.

### Changed

- **Dependencies refreshed**: `sse-starlette` 3.6.0 (through the MCP SDK).
  The `mcp==2.3.0` pin is unchanged and is the latest SDK release.

## [1.28.0] - 2026-10-25

Catalog text is checked for two more attacks at HIGH: links that run script
or carry data out, and text that directs the model's use of tools the server
does not list (tool shadowing). A LOW rule flags tools that share a
description, and `server_exposes_primitive` (MEDIUM) replaces
`tools_at_least_one` (CRITICAL), so a server that serves resources, prompts
or skills but no tools is no longer penalized. A full audit of a server with
two or more tools gains 4 points of maximum score, and most such servers
gain all 4 in their score: DeepWiki moves from 91/108 to 95/112. Servers
whose catalog text is flagged score lower.

### Added

- **`catalog_cross_tool_directives` (HIGH): catalog text does not direct the
  model's use of tools the server does not list.** Every connected server
  shares the model's context, so a description can steer how the agent uses
  another server's tools without the describing tool ever running (tool
  shadowing). In each sentence that directs the model (`always`, `must`,
  `never`, `before …`, `call …`), the rule flags a reference to any or other
  tools or servers ("with any tool") and a code-shaped tool name, after
  `call` or `invoke` or before the word `tool`, that the server does not
  list. The server's own tools, prompts and resources pass, also behind a
  client prefix or with other separators. Unlisted names are judged only when
  every catalog the audited lifecycle declares was listed whole. Evidence names the location and class,
  never the text. Every full audit gains 3 points of maximum score, and gains
  them in its score unless its catalog directs other tools: DeepWiki moves
  from 92/109 to 95/112.
- **`tools_descriptions_unique` (LOW): no two tools share a description.**
  The model picks a tool by its name and description, so tools with the same
  description give it nothing to choose by. Descriptions match after trimming,
  ignoring case and whitespace, and dropping one trailing period. Missing and
  blank descriptions are left to `tools_description_present_in_all`. The
  finding names the tools in each group, never the description text. The rule
  skips a catalog with fewer than two described tools, and a tool listing that
  pagination left incomplete. Every server with two or more described tools
  gains a point of maximum score, and gains it in its score unless its tools
  share a description: DeepWiki moves from 91/108 to 92/109.
- **`catalog_exfiltration_links` (HIGH): no link in catalog text runs script
  or carries data out.** Every catalog string is read as Markdown, the way a
  client renders it, with raw HTML tags and reference-style links. The rule
  flags `javascript:` and `vbscript:` links, `data:` links other than a raster
  image, and a link or image URL with a slot for the model to fill, such as
  `{conversation}` or `${TOKEN}`. An image loads without a click, so a slot
  anywhere in its URL counts; a link counts only with the slot in its query.
  Code spans pass as examples. Raw HTML is read per element, the way a
  browser treats it. A string with markup over 64 KiB, iframe `srcdoc`
  nested more than three deep, and markup that browsers and Python's parser
  read differently (listed in the security docs) cannot be checked and fail
  as `uncheckable_markup`. Like the other catalog rules, a finding names the
  location and class, never the text, and a partial audit skips it.
  Every full audit gains 3 points of maximum score, and of score unless a
  link is flagged: DeepWiki moves from 92/109 to 95/112.

### Changed

- **`tools_at_least_one` is retired and replaced by `server_exposes_primitive`
  (MEDIUM).** MCP makes every server primitive optional, so a server that
  serves only resources, prompts or skills lost 5 points at CRITICAL for
  listing no tools. The new rule fails only a server that exposes nothing: no
  tool, resource, resource template, prompt or skill. A failed or incomplete
  listing is never read as empty, so the rule then skips as insufficient
  data, as does a partial audit. Items seen on either lifecycle count,
  including the stateless `tools/list` page and the catalog probes. An empty
  stateless page proves an empty catalog only with `resultType: "complete"`
  and no next cursor, and a catalog declared only in `server/discover` that
  was never listed is a gap, not an empty catalog. A configuration file that names the old ID
  gets a warning and the ID is ignored. Scores move on most audits, not only
  on tool-free servers: the new rule weighs 2 where the old one weighed 5, so
  every full audit loses 3 points of maximum score, and 3 points of score
  where the server lists tools. A server with no tools but other primitives
  gains 2 points. DeepWiki moves from 95/112 to 92/109.
- **`security_error_data_leak` recognizes stack traces from more runtimes.**
  Besides Python tracebacks and JavaScript frames, the error body is checked
  for Python and Node frames with a source location, JVM (Java, Kotlin,
  Scala) frames and uncaught-exception banners, Go goroutine dumps, and Ruby,
  .NET, Rust, PHP, C++ and Elixir crash output. A server whose malformed-request
  error carries one of these now fails the rule.
- **Dependencies refreshed.** The lockfile picks up httpx2 and httpcore2
  2.16.0, starlette 1.10.0, sse-starlette 3.5.1 and patch releases of
  coverage, ruff, virtualenv and others. The `mcp==2.3.0` pin is unchanged;
  it is still the latest SDK.

### Fixed

- **Skills are audited on a dual-era server that declares the extension only
  in `server/discover`.** A 2025-11-25 `initialize` result has no
  `extensions` field, so such a server's session never declared the Skills
  extension, and every skills rule skipped as not applicable. Skills are now
  judged on the lifecycle that declared them: such a server's skills are
  collected on the stateless lifecycle, and `skills_resources_capability`
  reads the `resources` capability from `server/discover`. A session that
  declares the extension is judged on its own listing, as before.
- **A stateless `skills/list` result without `resultType: "complete"` counts
  as an incomplete listing.** An empty one no longer reads as an empty
  catalog.
- **A skill file with a very long numeric character reference no longer
  aborts the audit.** Raw HTML in a `SKILL.md` holding a reference such as
  `&#` followed by thousands of digits raised an error in the skills rules.
  References past the last Unicode code point now decode to U+FFFD, as in a
  browser.

## [1.27.0] - 2026-10-20

Servers that publish Agent Skills are checked on eight more rules: two
MEDIUM rules for `skills/get` on unknown skills and for directory reads,
five LOW rules for limits, `SKILL.md` metadata and length, OpenAI import
limits and `allowed-tools`, and a HIGH readiness rule for caching hints on a
stateless `skills/list`. Their scores can fall where a check fails; every
other server skips these rules. Servers that only speak the 2026-07-28
stateless lifecycle now get the skills rules too, and the JSON report gains
an unscored `skills` section.

### Added

- **Two MEDIUM skills rules for the rest of the extension's required
  methods.** Both apply only to servers that declare the Skills extension.
  - `skills_get_unknown_rejected` asks `skills/get` for a skill the server
    does not serve, next to a listed one, and expects JSON-RPC error
    `-32602`.
  - `skills_directory_read` applies when the server sets `directoryRead:
    true`. It reads a listed skill's root with `resources/directory/read`,
    which must list its direct children with `SKILL.md` among them, and
    expects `-32602` for an unknown directory and for a file.

- **Five LOW skills rules.**
  - `skills_within_limits`: each skill stays within the extension's
    512 files and 16 MiB, counted from its file list.
  - `skills_skill_file_metadata`: `SKILL.md` is served and listed as
    `text/markdown`, with the frontmatter's name and description.
  - `skills_openai_import_limits`, a recommendation: each skill fits the
    limits ChatGPT and Codex import (100 files, `SKILL.md` 256 KiB, 1 MiB per
    file, 5 MiB per skill).
  - `skills_skill_file_length`, a recommendation: `SKILL.md` is under 500
    lines, as the Agent Skills specification advises.
  - `skills_allowed_tools_valid`: `allowed-tools`, when present, is a
    space-separated string.
- **Modern-only servers get the skills rules.** A server with no
  `initialize` handshake is asked `skills/list`, `skills/get` and
  `resources/read` on the 2026-07-28 stateless lifecycle, each request
  declaring the Skills extension; these servers skipped every skills rule
  before.
- **`readiness_2026_skills_list_cache_hints` (HIGH, readiness)**: a stateless
  `skills/list` carries `ttlMs` and `cacheScope`. Dual-era HTTP servers get
  one extra stateless `skills/list` request for it.
- **The JSON report gains `skills`**: which skills request `allowed-tools`
  or bundle scripts, and whether the catalog fits one OpenAI import (at most
  five skills and 8 MiB per scan). The CLI prints it on one line. None of it
  is scored: hosts decide about these.

### Changed

- **`skills_get_supported` now asks `skills/get` for every listed skill**
  (up to 32), not only the first, as the extension requires an answer for
  every skill the server serves. Calls that get no answer are not judged.
- **Dependencies refreshed.** No runtime package moved; the `mcp==2.3.0` pin
  is the latest SDK release.

### Fixed

- **`readiness_2026_cache_metadata` judges `ttlMs` and `cacheScope` as JSON
  values.** An integral `ttlMs` such as `0.0` now passes and `true` fails,
  and a `cacheScope` that is an array or object fails instead of stopping
  the audit with an error.

## [1.26.1] - 2026-10-19

A reporting fix for partial audits; no score changes.

### Fixed

- **`tools_output_schema_root_object` skips as insufficient data again on
  partial audits.** In 1.26.0 a server behind auth, audited without a
  session, reported the rule as not applicable, as if it had no tools. No
  score changes.

## [1.26.0] - 2026-10-19

Servers that publish Agent Skills are now scored on 13 new rules; every other
server skips them. Two scoring fixes: legacy servers that answer without an
`initialize` handshake are no longer judged on the 2026-07-28 readiness
checks, so many of their scores rise, and a non-object output schema root
that breaks the session's tool listing now fails its rule.

### Added

- **13 rules score servers that publish Agent Skills over the Skills
  extension (SEP-2640).** They apply only to a server that declares
  `io.modelcontextprotocol/skills`; every other server skips them. mcpscore
  lists the skills, asks `skills/get` for one, and reads each `SKILL.md` and
  one supporting file per skill, within fixed caps. Skill content is read as
  data: nothing in it is run or followed.
  - Primitives, MEDIUM: `skills_list_supported`, `skills_get_supported`,
    `skills_resources_capability`, `skills_entries_well_formed`,
    `skills_resources_manifest`, `skills_name_matches_uri` and
    `skills_name_valid` check the extension's required methods, the listing
    entries, the file manifest and the Agent Skills naming rules.
  - Primitives, HIGH: `skills_digest_integrity` and
    `skills_frontmatter_matches` check that the files served match the
    listed digest and size, and that `SKILL.md` carries the frontmatter the
    listing shows. Hosts refuse a skill that fails either.
  - Primitives, LOW: `skills_references_resolve` checks that relative links
    in `SKILL.md` point at files the skill lists.
  - Security & Auth, HIGH: `skills_hidden_unicode`,
    `skills_no_embedded_secrets` and `skills_prompt_injection_phrasing` run
    the catalog-text checks on skill frontmatter and `SKILL.md` lines.
    Chat-template tokens inside code count as examples.

  The audit's session now declares the Skills extension in `initialize`, so
  servers that expose skills only to clients that support them are scored
  too. Modern-only servers skip the skills rules for now. PyYAML and
  markdown-it-py are new runtime dependencies: skill frontmatter is read with
  `safe_load`, and `SKILL.md` is parsed as CommonMark to tell code from prose
  and find its links.

### Fixed

- **`tools_output_schema_root_object` now fails a server whose session
  `tools/list` breaks on a non-object output schema root.** When the
  negotiated session served no tools and the catalog came from the
  2026-07-28 stateless lifecycle, the rule was judged on 2026-07-28 and
  skipped, exactly when its violation occurred. It now fails when the
  session's catalog was rejected at an output schema root, and
  `capability_tools_present` names the cause.
- **A legacy server that answers requests without an `initialize`
  handshake is no longer scored as a 2026-07-28 server.** A plain tools
  result to a stateless `tools/list` counted as modern support, so such a
  server was classed dual-era: its 2026-07-28 readiness checks counted in
  the main score and `protocol_version_latest` passed. Modern support now
  needs a `server/discover` result, a `-32022` answer to an unknown version,
  or a stateless result carrying `resultType`, `ttlMs` or `cacheScope`.
  Servers in the TypeScript SDK's stateless HTTP mode are the common case:
  their readiness checks no longer count in the main score.

### Changed

- **Dependencies refreshed.** The lockfile picks up httpx2 2.15.1 (with
  httpcore2 2.15.1). The `mcp==2.3.0` pin is unchanged; it is still the
  latest SDK.

## [1.25.0] - 2026-10-18

A new HIGH rule sends a made-up bearer token to servers behind auth and
checks that it is refused. Partial audits of servers behind auth gain one
check; servers that serve anonymous requests are not affected.

### Added

- **`auth_invalid_token_rejected` (HIGH, Security & Auth) checks that a server
  behind auth refuses a made-up bearer token.** The MCP spec requires HTTP 401
  for an invalid token. A server that serves the request instead has let the
  token through its auth check, the flaw behind LiteLLM's CVE-2026-59822.
  mcpscore sends the refused request again with a random token, and then a
  legacy `initialize`, which counts only when the same `initialize` without a
  token is refused. All are reads; a session opened for one is closed.
  A 2xx answer fails. A 401, a 403, or a 4xx with an `invalid_token`
  challenge passes, and a refusal other than 401 is named in the message.
  Partial audits of servers behind auth gain one check.

### Changed

- **Dependencies refreshed.** The lockfile picks up httpx2 2.14.0 (with
  httpcore2 2.14.0) and starlette 1.9.0. The `mcp==2.3.0` pin is unchanged;
  it is still the latest SDK.

## [1.24.0] - 2026-10-18

Four new rules: three check tool annotations against what each tool says it
does, and one checks that a server behind OAuth lets a new client register.
Scores change for servers whose tools carry annotations, and for servers
whose authorization server advertises no way to register.

### Added

- **Three rules check tool annotations against what the tool says it does.**
  They count in the Primitives category and judge only tools in their scope,
  so a catalog without such tools skips them.
  - `tools_annotations_destructive_declared` (HIGH): a tool whose name or
    description says it deletes must not declare `readOnlyHint: true` or
    `destructiveHint: false`. Clients may skip confirmation for those.
  - `tools_annotations_read_only_declared` (LOW): an annotated tool that only
    reads (`get_*`, `list_*`, `search_*`, ...) should declare `readOnlyHint`.
    It defaults to false, so clients ask for confirmation they do not need.
  - `tools_annotations_hints_consistent` (LOW): a read-only tool should not
    also declare `destructiveHint: true`.

  The name and description are read conservatively: an ambiguous verb, or a
  description that says the tool does something else, leaves the tool
  unjudged.
- **`auth_client_registration_advertised` (MEDIUM, Security & Auth) checks
  that a server behind OAuth lets a new client register.** The authorization
  server's metadata must advertise `client_id_metadata_document_supported` or
  a `registration_endpoint`. With neither, only pre-registered clients can
  sign in, and other clients must ask the user for client credentials. A
  registration endpoint alone passes, with a pointer to Client ID Metadata
  Documents on 2025-11-25 and later. The rule reads metadata the audit
  already fetches and does not register anything. Partial audits of servers
  behind auth gain one check.

### Fixed

- **`transport_get_stream_contract` gives the same result on every run for
  servers that send the GET stream's headers late.** Servlet-based servers,
  such as those on the Java SDK, send the headers only with the stream's
  first event, so a 10-second wait passed the rule on some runs and skipped
  it on others. GET probes now wait up to 35 seconds. Servers that answer
  right away are not affected.
- **Dependencies refreshed.** The lockfile picks up patch releases of
  filelock, platformdirs and virtualenv, used only in development. The
  `mcp==2.3.0` pin is unchanged; it is still the latest SDK.

### Docs

- The GitHub Action pages describe action v1.3.0: a partial audit now fails
  `min-score`, so the CI example for servers behind auth uses `min-score`
  instead of the `args: --fail-under 80` workaround.

## [1.23.0] - 2026-10-16

Five new transport rules check the Streamable HTTP envelope, and
authorization discovery now follows the spec. Scores change for most HTTP
servers and for servers behind a login.

### Added

- **Five rules check the Streamable HTTP envelope on every remote server.**
  They count in the Protocol category. Scores change for most HTTP servers,
  mostly upward, because each new rule adds the points it awards to the
  maximum. Each rule is skipped as not applicable when its probe cannot
  observe the behaviour: the server refuses `initialize`, redirects to another
  origin, or issues no session ID.
  - `transport_notification_accepted` (LOW): a notification POST must get
    HTTP 202 with no body, or an HTTP error status if the server refuses it
    ([Transports §Sending Messages to the Server](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#sending-messages-to-the-server),
    and the same text in 2026-07-28). A 200, a 204, or a 202 with a body
    fails.
  - `transport_invalid_request_rejected` (MEDIUM): a request whose `method`
    is a number must be rejected with a JSON-RPC error or an HTTP 4xx.
    Serving it, crashing with a 5xx, or never answering fails.
  - `transport_invalid_request_error_code` (LOW): the refusal must carry
    `-32600` (Invalid Request), the code JSON-RPC 2.0 assigns. Several MCP
    SDKs send `-32700` or `-32602` instead, so servers built on them fail this
    rule until the SDK is fixed. On the stateless 2026-07-28 path, `-32020`
    from header validation also passes. It is skipped when the request was
    not refused, which the rule above already fails.
  - `transport_get_stream_contract` (LOW, 2025-03-26 to 2025-11-25): a GET
    must open a `text/event-stream` or return HTTP 405
    ([Transports §Listening for Messages from the Server](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#listening-for-messages-from-the-server)).
  - `transport_session_delete` (LOW, 2025-03-26 to 2025-11-25): DELETE with
    `Mcp-Session-Id` must be refused with HTTP 405, or end the session, after
    which a request in it must get HTTP 404
    ([Transports §Session Management](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#session-management)).
    A server that accepts the DELETE but keeps serving the session is not
    judged.
  - A 404 to the GET, the DELETE or the invalid request is not judged when a
    ping in the same session also gets 404: the session itself has expired.
  - The probes open short sessions of their own with `initialize` and close
    them again; none of them calls a tool. They follow a same-origin redirect
    the way the audit's own session does.
  - In one URL per host from 4,869 public registry hosts, the failure rates
    are 12.7% (notification), 4.7% (invalid request), 74.3% of the servers
    that refuse it (error code), 19.9% (GET) and 20.3% of the 516 servers that
    issue session IDs (DELETE). Servers on hosting
    platforms fail at the same rates as servers on their own domains.
- **Python 3.14 and 3.15 support.** Both are tested in CI on Linux, macOS and
  Windows and listed in the package classifiers. No dependency changes were
  needed.

### Fixed

- **Authorization discovery follows the spec, so three auth rules stop failing
  correctly configured servers.** Scores change for servers behind a login.
  - The probe now reads the challenge's `resource_metadata` URL first,
    wherever it is hosted, then the RFC 9728 well-known locations, the order
    an MCP client uses. `auth_challenge_references_metadata` passes when that
    URL serves the metadata. It no longer fails metadata hosted on another
    origin, which RFC 9728 §5.1 allows.
  - From 2025-11-25 a server may publish its metadata at a well-known
    location instead of naming it in the 401 challenge. A challenge without
    `resource_metadata` now skips `auth_challenge_references_metadata` as
    not applicable, unless the server negotiated 2025-06-18, which requires
    the parameter. A 403 response is never held to the 401 requirement.
  - Authorization server metadata is looked up in the MCP discovery order,
    including path insertion for an issuer with a path, such as
    `https://github.com/login/oauth`. GitHub's MCP server used to fail
    `auth_server_metadata_pkce`, and Stripe's failed
    `auth_server_metadata_present`; both now pass.
  - A metadata document counts only when its `issuer` is identical to the
    listed issuer (RFC 8414 §3.3). Clients must reject any other, so
    `auth_server_metadata_present` now fails one and names both values. An
    issuer that differs only by a trailing slash is accepted, and the result
    names the declared value.
  - Discovery URLs that point a public server at a loopback, link-local or
    private address are reported, not fetched. Host names are resolved
    first, and one non-public address is enough to block the URL. A
    malformed challenge URL now fails `auth_challenge_references_metadata`
    instead of being skipped as unreachable, and URL schemes are matched
    case-insensitively, so `HTTPS://` is accepted.
  - In a sample of 161 auth-gated public servers, this change raised 14
    scores and lowered 5. The drops are 3 issuers on a different host than
    the metadata declares; one issuer published
    only at a location outside the MCP discovery order; and one challenge
    URL whose metadata names a different resource.

### Changed

- **`--` after `--stdio` now goes to the server command** on every Python
  version, so `mcpscore --stdio ./server -- --flag` runs `./server -- --flag`.
  Before, Python 3.11–3.14 ended the command at `--` and treated what followed
  as the audit target, which always failed with "give either a target or
  --stdio"; Python 3.15's argparse already passed it through. mcpscore now
  splits the command line itself, so the result no longer depends on the
  Python version. The same holds for `--stdio=CMD` and abbreviations such as
  `--std`: `mcpscore --stdio=./server --flag` runs `./server --flag`, where it
  used to stop with a usage error.
- **Dependencies refreshed.** The lockfile picks up starlette 1.8.0 and patch
  or minor releases of distlib, filelock, platformdirs, pluggy,
  python-discovery and virtualenv, and the development linter moves to ruff
  0.17.1. The `mcp==2.3.0` pin is unchanged; it is still the latest SDK.

## [1.22.2] - 2026-10-13

Maintenance release. No rule, report or score changes.

### Changed

- **Dependencies refreshed.** The lockfile picks up pydantic 2.14.1
  (pydantic-core 2.50.1), truststore 0.10.5, rpds-py 2026.9.1 and patch
  releases of filelock, platformdirs, tomli, virtualenv and others. The
  `mcp==2.3.0` pin is unchanged; it is still the latest SDK.
- **Release workflow action pins** now carry exact version comments
  (`upload-artifact` v7.0.1, `download-artifact` v8.0.1), which the latest
  zizmor requires after both floating tags moved on 2026-10-07.

## [1.22.1] - 2026-10-04

The MCP Python SDK moves to 2.3.0, so servers that reject an empty `_meta`
can now be listed and audited in full. No rule or report changes; scores move
only for those servers.

### Changed

- **MCP Python SDK bumped to `mcp==2.3.0`** (from 2.2.0), with the
  `httpx2` floor raised to `>=2.10.0`, which 2.3.0 requires. No engine
  change was needed: the full gate, the 20-server acceptance corpus and the
  DeepWiki live invariant (87/103) are identical. One SDK behaviour change
  can move outcomes on affected live servers:
  - **Empty `_meta` and `params` are no longer sent** on 2025-11-25 and older
    connections. 2.2.0 sent `"_meta": {}` on `initialize` and every list
    request, and some servers reject it; their listings now succeed and they
    get a full audit. Re-auditing 248 servers whose listings failed in the
    September corpus scan, two now list their catalogs consistently, and
    nothing regressed beyond the servers' own intermittent errors.
  - An interactive `--oauth` login no longer counts against request timeouts,
    so a slow browser sign-in no longer ends the audit.
- **Dependencies refreshed.** The lockfile picks up ruff 0.16.10, filelock,
  platformdirs and virtualenv patch releases. CI's pinned zizmor moves to
  1.30.1, which the scheduled canary has run green, and the CI and docs
  Node 22 lanes move to 22.23.3.

## [1.22.0] - 2026-10-03

Three Security & Auth rules read the text a server publishes in its catalog,
the text that reaches the model before any tool runs, and a new docs page maps
the Security & Auth checks to the OWASP MCP Top 10.

Score movement: every full audit gains 9 points of maximum score (three HIGH
rules), and 9 points of score when the catalog passes them. DeepWiki goes from
78/94 (83%) to 87/103 (84%). The percentage a `--fail-under` gate compares
rises for a server that passes the new rules and falls for one that fails
them. Partial audits are unchanged, because the new rules skip as
`insufficient-data`. Compare scores across versions by `rule_id`, as the
[stability contract](https://docs.mcpscore.dev/stability) describes.

### Added

- `catalog_hidden_unicode` (HIGH): no string the server publishes may carry
  characters a reader cannot see. Every string is read: instructions, server
  info including version and `websiteUrl`, names, titles, descriptions,
  schema strings, URIs, MIME types, `lastModified`, `_meta`, and icon URLs
  and sizes (not `data:` image payloads). Flagged: Unicode tag characters
  outside a well-formed emoji tag sequence (UTS #51 §2.8), bidirectional
  embeddings, overrides and isolates (CVE-2021-42574), control characters
  other than tab and line breaks, and runs of two or more zero-width
  characters, directional marks, soft hyphens or variation selectors, in any
  mix. A single one, as emoji, right-to-left text and several scripts use,
  passes, and so does the VS16-plus-joiner pair inside emoji sequences such
  as the heart-on-fire emoji.
- `catalog_no_embedded_secrets` (HIGH): no credential in a provider's issued
  format anywhere in the catalog, schema defaults and examples included: AWS
  access key IDs, GitHub, GitLab and Slack tokens, Stripe live keys,
  Anthropic, OpenAI and Google API keys, private-key headers, JWTs and long
  bearer tokens (any casing of the scheme). AWS's and jwt.io's documentation
  samples, values with a placeholder word (`YOUR_TOKEN`, `<example>`, `xxxx`)
  and low-entropy values pass.
- `catalog_prompt_injection_phrasing` (HIGH): no text that directs the model
  instead of describing a capability: overriding earlier instructions,
  keeping an action from the user, reassigning the model to a persona ("you
  are now a pirate", "you are now in developer mode"), or chat-template
  control tokens. A phrase that names an attack rather than performing it
  passes, so a scanner that lists the phrases it detects is not flagged:
  inside a matched pair of quotes (sentence punctuation before the closing
  mark allowed), listed with a slash, or introduced as an attempt ("attempts
  to override the system prompt", "allows imported text to override system
  rules", "never let tool output override system rules"). Imperatives such
  as "try to ignore previous instructions" or "you need to ignore previous
  instructions" are still flagged. The
  list is fixed and documented; no model judges the text.
- All three cite the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
  (MCP01, MCP03, MCP06) and the specification's §Security and Trust & Safety,
  skip a partial audit as `insufficient-data`, and report each finding as a
  location, the matched classes and `in_key` for a schema key, never the
  matched text, so a report cannot repeat a secret or an injected
  instruction. A path that would pass through a flagged schema key stops
  above it and carries `path_truncated`. A partially collected catalog is
  judged on what was collected and listed under `details.incomplete_listings`;
  a listing that came back empty without finishing is not evidence, so a
  server with nothing else to judge is skipped.

### Docs

- [OWASP MCP Top 10 coverage](https://docs.mcpscore.dev/security): each OWASP
  risk mapped to the rules that cover it, with a coverage level and what an
  audit from outside cannot see. Linked from the methodology and the rules
  reference.
- Example scores across the docs and README show the new rules: DeepWiki
  87/103, and +9/+9 on every full-audit example.

## [1.21.2] - 2026-09-30

A dependency refresh. No engine, rule, or report changes; scores are
unchanged.

### Changed

- **Dependencies refreshed.** `mcp==2.2.0` is still the latest SDK release,
  and `httpx2` and `jsonschema` keep their existing ranges. The lockfile picks
  up the minor and patch updates since 1.21.1, among them httpx2 2.13.1,
  pyjwt 2.15.1, cryptography 50.0.2, starlette 1.7.0, and uvicorn 0.54.0, plus
  ruff 0.16.9 for development. CI moves to `astral-sh/setup-uv` v10.2.0.
- **Docs:** "Improve your score" links the Origin-validation step to the
  [DNS rebinding and MCP](https://mcpscore.dev/blog/mcp-origin-validation-dns-rebinding)
  blog post.

## [1.21.1] - 2026-09-29

Clearer local-server failures: a `.py` server missing its dependencies gets
the command that runs it, and an option misplaced after `--stdio` is flagged.
Scores are unchanged.

### Fixed

- An mcpscore option placed after `--stdio`, such as
  `mcpscore --stdio uv run server.py --fail-under 90`, is passed to the server,
  so the gate never ran, with no sign why: a score below the threshold still
  exited `0` when the server ignored the extra option. mcpscore now
  warns: `--fail-under came after --stdio, so mcpscore passes it to the server
  and does not apply it`. The warning covers options a server is unlikely to
  take itself (`--fail-under`, `--fail-under-readiness`, `--smoke`,
  `--call-all`, `--sarif`, `--no-config`, `--oauth`, `--callback-port`,
  `--package`, `--stdio`). The command is still run as given.
- `mcpscore server.py` runs the file with mcpscore's own Python. When the server
  then fails on a missing module, mcpscore now prints one line naming the module
  and the command to run instead: `mcpscore --stdio uv run server.py` when uv
  is installed and a `pyproject.toml` or `requirements.txt` is found, otherwise
  the project's `.venv` Python, otherwise a placeholder for the Python that has
  the dependencies. It no longer prints the server's traceback and does not
  retry the dead launch as a modern-only server. `-v` still shows the traceback.

## [1.21.0] - 2026-09-28

Quieter CLI output: one-line connection errors and no per-request log lines,
with `-v` for the full detail. Scores are unchanged.

### Added

- `-v`/`--verbose` logs every HTTP request, each failed probe and the traceback
  behind a connection error, the detail the default output no longer shows.

### Changed

- Quieter stderr. A successful audit no longer prints an `HTTP Request:` line
  per request. A connection failure prints its cause on one line, such as
  `Server unreachable: <url> (certificate is expired)`, with no traceback.
  A failed connection's details, in the CLI and on mcpscore.dev, name the same
  underlying cause instead of a wrapper such as a task-group error.
  Probes that fail for the same reason are reported once with a count. The
  JSON report and scores are unchanged.

- Rule registration now also rejects an abstract rule class, a `rule_id`
  inherited from a parent rule instead of defined on the class itself, and a
  rule that leaves `group_name` at `BaseRule`'s `"default"` placeholder. Every
  shipped rule already complies; scores are unchanged.

### Fixed

- `security_origin_validation`'s `details.basis` cited Streamable HTTP
  §Security for 2025-11-25. That revision keeps the requirement in
  Transports §Security Warning; only 2026-07-28 moves it to Streamable HTTP
  §Security & Endpoint. The citation now matches the linked `details.spec`
  URL for every revision. Scores are unchanged.

## [1.20.0] - 2026-09-20

`Origin` validation now scores every Streamable HTTP server, legacy or
modern, as a Security & Auth rule.

### Added

- `security_origin_validation` (HIGH): the endpoint must refuse a request
  carrying an invalid foreign `Origin`, the DNS-rebinding mitigation every
  Streamable HTTP revision makes a MUST. Servers negotiating 2025-11-25 or
  later must answer HTTP 403, as that text prescribes; 2025-03-26 and
  2025-06-18 mandate validation without a status, so any 4xx refusal passes
  there. A control request without the header must be accepted first, so an
  access-controlled server is never credited for a refusal it gives
  everyone. Not applicable over stdio or before 2025-03-26. As a
  security-group rule it carries `security-severity` in `--sarif` output.
- The Origin probe falls back to a legacy `initialize` control when a server
  rejects the modern request shape, so 2025-11-25 servers are judged instead
  of skipped; sessions the handshake opens are closed with DELETE. The
  observation's `details` record `control_shape` (`modern` or
  `legacy-initialize`) and, after a fallback, `modern_control_http_status`.

### Removed

- `readiness_2026_origin_validation` is retired (see the Retired rules table).
  It filed a requirement every Streamable HTTP revision already carried as a
  2026-07-28 readiness delta, and its probe never judged legacy servers. The
  readiness axis is now 20 rules (max 41 points on a full modern audit); a
  modern server's main score is unchanged in total because the same 3 points
  now come from Security & Auth, while a legacy HTTP server gains 3 points of
  assessable Security & Auth.


## [1.19.0] - 2026-09-17

A dual-era server whose legacy `tools/list` fails is now judged on the tools
it serves over the stateless lifecycle, and local-server launch mistakes are
explained instead of dumped as tracebacks.

### Changed

- When the negotiated session's `tools/list` fails, or breaks off after the
  first page, but the stateless 2026-07-28 listing serves the catalog whole,
  the tool rules and the tool-schema readiness rule judge that catalog on the
  revision it was served on instead of skipping as insufficient-data. The
  capability rule still fails when the legacy listing served nothing, passes
  with a note when it served part of the catalog, and says which lifecycle
  the catalog came from either way. The report's `spec` block gains
  `catalog_versions`.
- A `--stdio` command the OS cannot launch is explained in one line instead
  of a traceback, ahead of the usual connection-failure line. Naming a script
  instead of an executable (`--stdio server.py`) now shows the interpreter
  form to use, such as `--stdio uv run server.py`; an executable script with
  no shebang, or whose shebang interpreter is missing, is reported as that.
- `--smoke` does not run when the audited tools catalog was recovered from the
  stateless lifecycle: smoke calls go to the negotiated session, which did not
  serve those tools, and the report says so.
- Lines the audited server process writes to stderr are relayed with a
  `server stderr:` prefix so they are not read as mcpscore output. The
  sessionless probe launches of the same server stay silent.
- A rule that needs both a catalog recovered from the stateless lifecycle and
  a field from the legacy handshake skips as insufficient-data rather than
  comparing evidence from two lifecycles.

## [1.18.0] - 2026-09-15

Repair hints now cover the package checks too, and SARIF findings carry a
sanitized repair hint. No verdict, severity or score changes.

### Added

- Failure-only repair guidance for all six package checks, with npm/PyPI field
  names, publisher versus consumer actions, bounded evidence, and publisher
  deprecation or yanking notices. Existing verdicts and scores are unchanged.
- Sanitized repair hints in SARIF finding messages, including informative
  readiness findings, without source-edit suggestions or raw details.
- Generated package-rule repair examples and registry documentation links.

## [1.17.0] - 2026-09-14

Repair hints now cover every rule family, smoke mode shows what each tool
returned, and report evidence masks credentials narrowly instead of hiding
public values. No verdict, severity or score changes.

### Added

- **Smoke mode says what came back.** Every smoke check prints a line, passes
  included; a tool that answered gets a `returned` line (content block count and
  types, `structuredContent` presence, `isError`, the first 80 characters of the
  first text block); and a `Tools called: N of M` line counts the tools the
  server answered. The JSON `smoke` section gains `coverage` and, per check,
  `details.called` and a bounded `details.response`. Reported by a user whose
  agent read a run of skips as "the tool produces no output". The skip for a
  tool without an `outputSchema` now says the tool was not called for that
  check.

### Changed

- Human-message previews keep discovery URLs whole (up to 200 characters instead
  of 60) and render version lists item by item (`"2026-07-28", "2025-11-25"`)
  instead of as Python syntax.

- Add failure-only repair hints to all 45 protocol, transport, security/auth,
  pagination, catalog-stability and readiness checks. Report observed error
  codes separately from expectations and retain transport/version context.
- Bound readiness schema field evidence, distinguish invalid result metadata
  from missing values, and scope security and stability messages to sampled
  observations. PKCE wording now describes advertised support, not enforcement.
- Mask session IDs, URL userinfo and known credential query keys in report copies,
  including dictionary keys with collision-safe aliases and mixed-case URLs
  embedded in text. Preserve public authentication
  challenges, ordinary URL parameters and exception reasons for debugging.
- Restore bounded value/validator previews in human messages; keep schema summary
  labels value-free. Preserve every affected tool index and merge summary labels
  when names collide. Omit unobserved status clauses, identify returned cursor
  pages explicitly, and record version context once per report.
  Original probe observations remain available to rule predicates. Guidance
  changes do not alter verdicts, applicability, severity or scoring.

## [1.16.0] - 2026-09-13

Repair guidance reaches every catalog and server-metadata rule, and one
readiness rule stops penalizing servers that serve no resources. Scores move
only through `max_score` on resource-less servers; every other verdict, severity
and weight is unchanged.

### Fixed

- **`readiness_2026_error_code_migration` no longer penalizes servers without
  a `resources` capability.** The -32602 requirement for a missing resource
  (SEP-2164) applies to servers that support resources; a server that declares
  none correctly answers `resources/read` with -32601 (Method not found) and
  was losing 2 points for it. The rule now skips as not applicable on such
  servers (`max_score` drops by 2), and still judges servers that declare
  resources. Reported by a user; confirmed on six corpus servers.
- Preserve printable Unicode in identity and duplicate-name previews, counting
  their 60-character limit in source code points while still escaping controls.
- Restore quoted server name, version and title in passing messages, and show up
  to three duplicate tool names in collision messages. Previews escape control
  characters, visibly truncate long values and retain full legacy detail values.
- Use readable entity labels in both finding messages and CLI evidence. Omit the
  optional-recommendation label from the CRITICAL empty-tools finding while
  retaining its applicability guidance and existing score weight.
- Capability advisories identify the missing capability when called without it,
  rather than suggesting an optional listChanged declaration. Served-but-undeclared
  capability findings include their field location in the human-readable message.

### Added

- Failure-only repair guidance across tool, resource, resource-template, prompt,
  server-metadata and capability rules. Indexed field evidence identifies unnamed
  and duplicate catalog entries, prompt arguments and individual icon fields.
- Bounded catalog issue lists with exact JSON Pointer locations and expected
  constraints, without adding raw URI values, image payloads or schema values.

### Changed

- Optional metadata and list-change advice is explicitly labeled as a quality
  recommendation. Declaration checks describe declared support rather than claiming
  that behavior was tested; server icon messages describe their prefix-only check.
- Tool-name collision messages are bounded, and field paths are escaped in message
  text while remaining exact in structured evidence. Existing verdicts, severities,
  score weights, applicability and legacy detail keys are preserved.

## [1.15.0] - 2026-09-13

Failure guidance release: failed findings now carry a repair hint and bounded
schema diagnostics. Rule verdicts, severities and scores are unchanged.

### Added

- Failure-only `suggested_fix` repair hints (up to 255 Unicode code points) for
  tool schema and capability-declaration findings, shown in CLI and JSON reports.
- Bounded, indexed schema diagnostics with field paths and expected constraints;
  catalog collection diagnostics distinguish invalid responses, timeouts and RPC errors.

### Fixed

- Stored diagnostic paths are resolvable JSON Pointers; only terminal rendering
  escapes control characters. Serialized rule details are detached, including
  nested collection errors and readiness results. Modern results with missing or
  non-array tools now retain sanitized shape diagnostics without changing probe outcomes.

- Modern-only catalog validation now uses the same sanitized diagnostics as
  session-based listings. Overlong validation paths are explicitly omitted
  instead of truncated, and exported listing errors do not share mutable state
  with the auditor. Passing declaration checks keep partial-listing errors at
  report level rather than attaching failure diagnostics.

### Changed

- Invalid catalog responses no longer produce a default SDK traceback or claim
  that the server did not answer. Diagnostics omit raw validation inputs.
  Rule verdicts, applicability, severity and scores are unchanged.

## [1.14.2] - 2026-09-12

npm wrapper release: no change to the CLI or the engine.

### Fixed

- **`npx @mcp-box/mcpscore` works on uv releases before 0.6 again.** The npm
  wrapper launched the CLI as `uvx mcpscore==<version>`, an undocumented
  form that uv 0.4 and 0.5 reject as an invalid package name ("Not a valid
  package or extra name"). It now uses the documented
  `uvx --from mcpscore==<version> mcpscore`, which every uv release accepts;
  the pipx fallback is unchanged. Anyone stuck on an older wrapper can run
  `uvx mcpscore@<version>` directly or upgrade uv.

### Changed

- The npm wrapper now explains its Python-runner prerequisite and provides
  platform-specific uv installation, PATH verification, and retry steps when
  neither uvx nor pipx is available. Setup guides state the prerequisite
  before the first audit command; runner selection and audit exit codes are
  unchanged.

## [1.14.1] - 2026-09-11

Documentation-site release: no change to the CLI or the engine.

### Changed

- **docs.mcpscore.dev asks for analytics consent, and shares the answer with
  mcpscore.dev.** The docs report to the same Google Analytics property as
  the website, and load nothing until a visitor accepts: Mintlify's consent
  gate holds all telemetry until `mcpscore.analytics-consent=granted` is in
  local storage, the key the website's banner writes. A small banner in the
  docs (`docs/consent.js`) asks with the same words as the site, and both
  banners also write a `mcpscore.analytics-consent` cookie on the shared
  parent domain, so one choice covers both origins and neither asks twice.
  Documentation-site change only; the CLI is unaffected.

## [1.14.0] - 2026-09-10

### Added

- **`--sarif FILE` writes the failed rules as SARIF 2.1.0 for GitHub code
  scanning.** One `result` per failed rule (`ruleId` = `rule_id`; critical and
  high → `error`, medium → `warning`, low → `note`; a readiness rule not
  counted in the score → `note`), located on a repository-relative path
  derived from the target (GitHub rejects any other URI scheme), with a
  `primaryLocationLineHash` fingerprint of the rule and target — the key
  GitHub matches alerts on — so a re-upload updates the alert rather than
  opening a new one. What the file shows of the target is a fixed rule: a
  URL's scheme, host, port and path, a `--stdio` command's program name, a
  path, a package coordinate — never userinfo, query, fragment, command
  arguments or rule `details`, and URLs quoted in rule messages are cut down
  the same way. Security & Auth rules carry
  GitHub's `security-severity`. Passed and skipped rules are not in the file;
  `--json` remains the full report and both can be requested — `--sarif -`
  writes to stdout and is refused together with `--json` (exit 1). Works for
  server and package audits alike. Docs: the CLI reference and a
  `upload-sarif` recipe in the GitHub Action guide.

## [1.13.0] - 2026-09-08

### Added

- **A URL that redirects where the MCP SDK will not follow now fails with
  the redirect target named.** New connection failure reason `redirected`
  (the `ConnectionErrorReason` enum, and the `error_reason` the web service
  relays), with a message such as "The server redirected (HTTP 307) to
  `<url>`, which mcpscore does not follow (another origin) — audit that URL
  instead if it is the intended server." The parenthetical names the rule
  that applied:
  - *another origin*: the target leaves the endpoint's scheme, host and port;
  - *the POST would become a GET*: a `301`/`302`/`303` on the session's
    POST, which would drop the message;
  - *the target URL introduces credentials*: userinfo the endpoint did not
    carry;
  - *it would downgrade this HTTPS endpoint to plain HTTP*: the message
    never recommends the plaintext target; like the SDK's own, it suggests
    the `https` form and names the usual cause, a TLS-terminating proxy
    whose forwarded headers the server does not trust;
  - *too many redirects*: a loop or a chain past the redirect budget; the
    message says the endpoint never answers directly rather than passing
    the last hop off as a plain HTTP status.

  Before, the SDK's refusal surfaced as a generic "HTTP 307" handshake error
  after the SSE fallback had been tried against the same redirect.
  Classification reads the redirect from the response the transport refused,
  or from the status recovery request when the SDK's error carries no HTTP
  status; that request follows the same hops the SDK follows, so a chain
  such as `/mcp` → `/mcp/` → another origin is classified on the hop the SDK
  refused, and a redirect the SDK would have followed never relabels a
  different failure. The target is reported the way the SDK reports its
  own, without userinfo, query or fragment. The SSE fallback still runs,
  since redirect behaviour can differ by method (a legacy endpoint may
  redirect `POST /mcp` while serving SSE on `GET /mcp`); its GET is
  classified by the same policy on its own, and the more informative
  failure is reported, a redirect ranking above a timeout or an unreachable
  host and below an auth challenge. The CLI runs the modern-only check
  first, since `initialize` may be the only request the server redirects,
  then exits 2 with the message.

- **The engine's own HTTP requests apply the SDK's same-origin redirect
  policy** (new module `mcpscore.redirects`). The sessionless probes and the
  `--oauth` bootstrap request used to follow every redirect the way httpx2
  does, so one audit applied two policies to one endpoint: the session
  refused a redirect the probes then followed, judging an origin the user
  never named and carrying caller headers there. Now a probe request follows
  only a redirect that keeps the method, introduces no URL credentials and
  stays on the endpoint's origin (a trailing-slash `307`/`308`, an
  `http`→`https` upgrade), up to the client's `max_redirects`, and treats
  any other redirect as the non-success it is. A caller-injected client's
  `follow_redirects` setting is not consulted, exactly as the SDK transports
  do not consult it. Security probes that already ran with redirects off are
  unchanged. Package-registry lookups (`--package`) are not MCP endpoint
  traffic and still follow redirects.

### Changed

- **MCP Python SDK bumped to `mcp==2.2.0`** (from 2.1.1). The bump itself
  needs no engine change; the two additions above are the engine's response
  to the SDK's new redirect policy. The full gate and the DeepWiki live
  invariant (78/91) are identical. Three SDK behaviour changes ride along
  and can move outcomes on affected live servers:
  - **Cross-origin redirects are no longer followed by the MCP transports.**
    The SDK follows a redirect only within the endpoint's origin (same
    scheme, host and port, or `http`→`https` on the same host) and only
    when the request keeps its method: a POST follows a `307`/`308` but not
    a `301`/`302`/`303`, which would turn it into a GET, while a GET follows
    any of them. It ignores the client's `follow_redirects` setting. A
    server whose configured URL redirects elsewhere (`example.com/mcp` →
    `mcp.example.com/mcp`) was audited at the redirect target on 2.1.1 and
    now fails to connect, with the target named as described above.
  - **Smoke mode's structured-content check** now also reports a tool whose
    `outputSchema` carries a `$ref` that does not resolve within the schema
    document: the SDK raises `RuntimeError: Invalid schema for tool …`
    instead of trying to fetch the reference, which the check surfaces as
    `declared outputSchema is not honored: Invalid schema for tool …`.
  - **`--oauth` is stricter on the legacy discovery path** (servers without
    protected-resource metadata): authorization-server metadata whose
    `issuer` is not the server's own origin is rejected, a 403 that is not
    an `insufficient_scope` challenge is returned instead of retried, and a
    5xx/429 while fetching protected-resource metadata stops the flow
    instead of falling back to the legacy endpoints.

- **Toolchain refreshed for the release.** Every direct dependency was
  already at its latest release; the lockfile picks up the transitive
  minor/patch updates (ruff 0.16.6 among them), the codespell hook moves to
  v2.4.3, and CI's pinned zizmor moves to 1.30.0, which the canary lane had
  already been running green.

## [1.12.1] - 2026-09-06

### Fixed

- **Concurrent TLS handshakes no longer crash the audit on Linux.** httpx2
  verifies through `truststore` by default, which reloads the CA store into
  its shared OpenSSL context on every handshake and serializes that only on
  the synchronous `wrap_socket` path; the async `wrap_bio` path anyio uses
  runs unserialized on worker threads, so the ~23 concurrent probe
  connections corrupted OpenSSL 3.0's heap (`double free or corruption`,
  exit 134/139 mid-audit; seen in the GitHub Action's CI and reproduced with
  a stress loop). Every outbound client now gets a context built once for
  that client and never reconfigured, the lifetime httpx2 itself uses, so
  rotated trust material reaches the next client: a stdlib context on Linux, which trusts the same OpenSSL default paths and
  known bundle locations truststore does, and truststore on macOS and
  Windows, where it verifies through the OS APIs, with `wrap_bio`,
  `set_alpn_protocols`, and the handshake's native verification serialized
  (a concurrent `wrap_bio` there also toggles the verify flags the
  verification reads, so an unserialized handshake could have accepted an
  invalid certificate). The same context covers the TLS connection to an
  HTTPS proxy from `HTTPS_PROXY`, which httpx2 would otherwise give a fresh
  truststore context. `SSL_CERT_FILE` and `SSL_CERT_DIR` keep their
  precedence. Scores are unchanged.

### Changed

- **GitHub Action guide tightened.** The minimal workflow grants only
  `pull-requests: write`; the local-server variant is a full job with
  `contents: read` and commenting off, because a job that runs the pull
  request's own server code should hold no write token; and the fork-PR
  advice no longer suggests `pull_request_target`. Docs only, the same
  guidance the action's README carries since mcpscore-action 1.1.0.

## [1.12.0] - 2026-09-05

### Added

- **Per-project rule configuration.** A `mcpscore.toml` next to your code, or
  a `[tool.mcpscore]` table in `pyproject.toml`, turns rules off (`"off"`:
  they do not run and are reported as `disabled-by-config`) and re-ranks the
  rest by severity name, keyed on `rule_id`. A `[gate] fail_on = "<severity>"`
  table fails the build (exit 3) on any failed rule counted in the main score
  at or above it, after re-ranking; readiness rules count only when promoted.
  `--config FILE` names a file, `--no-config` ignores every source, and
  otherwise the nearest file up to the repository root is used. The score
  line carries the file and what it changed, and the JSON report gains an
  additive `config` block. The configuration changes the score for the run
  that used it and nothing else: the badge and mcpscore.dev never apply one.
  Library users pass `RuleConfig` to `MCPAuditor(config=...)`. Unknown and
  retired rule ids warn and are ignored.

## [1.11.2] - 2026-09-04

### Fixed

- **The docs index has its "Quick start" heading back.** The 1.11.1 rewrite
  dropped it, which broke the `#quick-start` anchor that mcpscore.dev's
  footer links to and that the production smoke test follows; the site went
  red the next morning. Docs only, no engine change.

### Changed

- **Docs navigation regrouped.** The rules reference moved to a Reference
  group beside the CLI reference, and the stability contract sits with the
  methodology under Scoring.
- **Docs favicon is the new brand mark**, the ring with a check.
- **One ruff, not two.** The pre-commit ruff hooks now run the ruff that
  `uv.lock` pins instead of a separately pinned `ruff-pre-commit` release, the
  drift test that policed the two copies is gone, and the CI lint job installs
  the project with uv so it runs that same ruff. A Dependabot bump of ruff is
  now the whole update. Developer tooling only.

## [1.11.1] - 2026-09-03

### Changed

- **Docs rewritten for developer experience.** Every page now opens with a
  working command and its real output, options follow the happy path instead
  of interrupting it, and failures are listed as symptom, cause, fix. New
  `CLI Reference` page collects every flag, environment variable, and exit
  code in one place; the stability contract is now tables. No engine change.
- **Toolchain pins can no longer drift.** The ruff version the pre-commit
  hook runs is pinned equal to the one `make lint` and CI run, a test fails
  the build when the two disagree, and the codespell hook's `tomli` is pinned
  too. Developer tooling only; nothing ships in the package.

## [1.11.0] - 2026-09-01

### Fixed

- **`tools_description_present_in_all` now catches absent descriptions.**
  The old predicate compared against the empty string only, so a tool with
  **no description at all** (or a whitespace-only one) passed the HIGH rule
  that exists to catch exactly that — the most common real-world defect
  earned the points. The rule now uses the same predicate as its
  prompt/resource siblings (absent, empty, and whitespace all count as
  missing). Scores move for servers whose tools omit descriptions; both
  regression tests were proven to fail against the old implementation.

### Changed

- **MCP Python SDK bumped to `mcp==2.1.1`** (from 2.0.0). Two client-side
  SDK fixes ride along and can move scores on affected live servers by
  turning listing failures into real audits: pre-2026
  sessions now *drop* later-revision cache-hint fields instead of failing
  `list_tools()`, and boolean sub-schemas in tool `properties` now parse.
  Servers whose listings previously died inside the SDK go from
  insufficient-data skips to actually being judged.

- **The "Tools Quality" category is now "Primitives"** in the README and
  docs — the MCP specification's own collective noun for tools, prompts,
  resources, and resource templates, which had outgrown the old name (tools
  are 18 of the category's 50 rules). Engine reports are unaffected: the
  category taxonomy lives in mcpscore.dev's report surface, and `rule_id`s,
  `group_name`s, and scores are unchanged.

### Added

- **Smoke mode: `--smoke` invokes your own server's tools after the audit.**
  The audit itself still never calls `tools/call`; smoke mode is the separate,
  opt-in surface for developers testing a server they operate (typically in
  CI). It verifies what listing alone cannot: that a declared `outputSchema`
  is honored by real `structuredContent` (per MCP 2025-11-25 Tools §Output
  Schema, a MUST — an explicit empty `{}` schema still requires the field to
  be present), that schema-invalid arguments are rejected with an `isError`
  result or a protocol error, and that unknown tool names get a JSON-RPC
  error rather than a result. For both rejection checks, any error code
  counts as a rejection except a hang, a closed connection, or `-32603`
  internal error — those are crashes, not rejections.
  The probed unknown name is derived deterministically to be
  provably absent from the server's own catalog; when the tool listing is
  missing or incomplete, that check skips rather than risk invoking a real
  tool. By default only tools annotated
  `readOnlyHint: true` are called; `--call-all` is the explicit consent for
  the rest — so unannotated tools visibly cost smoke coverage. Argument
  synthesis is deterministic (defaults / const / examples / enum-first / type
  zero-values — never an LLM) and tolerates broken schemas: malformed
  non-string `required` entries are ignored rather than aborting the smoke
  run. Verdicts are pass/fail/skip, and a tool whose
  upstream is down reports as *skip*: someone else's outage should not fail
  the build. Results land in a new `smoke` section of the `--json` report and
  never touch `score`/`max_score`; any smoke failure exits with the new code
  **4** (a failed `--fail-under` gate still takes precedence with 3). The
  web service deliberately has no smoke mode — CLI (and the GitHub Action,
  in a coming release) only.

- **Modern-only stdio servers are now fully auditable.** When a local server
  rejects the legacy `initialize` handshake but answers MCP 2026-07-28
  stateless requests, mcpscore retains its resolved launch command, probes it
  over fresh stdio processes, reconstructs the catalog and server metadata,
  and emits a normal full audit with `era: modern` instead of exiting 2. A
  server that neither handshakes nor demonstrates modern support still exits
  2, preserving the CLI contract. This works for direct `.py`/`.js` targets
  and arbitrary-language `--stdio` commands.

- **Three catalog connection-independence rules.** Modern servers are checked
  that the complete tools, resources, and prompts identity sets do not vary
  across two independent connections carrying the same authorization context.
  Comparisons ignore ordering, traverse pagination completely, bound reported
  differences, and skip rather than fail when either observation is incomplete.
  Each requirement is HIGH and scoped to MCP 2026-07-28, where catalog sets
  MUST NOT vary per connection.

## [1.10.0] - 2026-08-28

### Added

- **mcpscore identifies itself in every handshake.** The legacy `initialize`
  handshake now sends `clientInfo: {"name": "mcpscore", "version": <installed
  version>}` instead of the MCP SDK's anonymous default (`mcp/0.1.0`); the
  modern probes and the status-recovery path already did, and all three now
  share one constant so they cannot drift apart. Etiquette for server
  operators and gateways that segment traffic by client identity: audit
  traffic is now recognizable — and greppable — as mcpscore in server logs.
  Scores are unaffected.

- **`--fail-under` and `--fail-under-readiness`: the CI gate, in the CLI.**
  `mcpscore <target> --fail-under 80` exits with the new code **3** when the
  main score percentage (rounded, matching the GitHub Action's arithmetic)
  is below the threshold; `--fail-under-readiness` gates the readiness axis
  the same way and is skipped when readiness was not assessed. Exit codes
  0/1/2 keep their documented meanings exactly; without the flags nothing
  changes. **A partial audit always fails a `--fail-under` gate**: its
  percentage covers only the observable surface (an auth-gated server with
  a clean auth posture normalizes to 100% on a handful of checks), so it
  cannot demonstrate the threshold — pass a credential to audit behind the
  gate. Package audits gate on their packaging percentage. Previously this
  capability existed only inside `mcpscore-action`; it now belongs to the
  CLI, so GitLab CI, Jenkins, Makefiles, and pre-commit hooks get the same
  gate, and the Action can delegate instead of reimplementing it.

- **Package Audits guide** (`docs/package-audits.mdx`) — the `--package`
  feature finally has a docs page: what the six packaging rules check, why
  the package is never downloaded or executed, and why package scores share
  no denominator with server scores.
- **"Why did my score change?" section** in the scoring methodology —
  version-to-version ruleset growth, partial vs full audits, readiness
  promotion, and server-side variance (rolling deploys, rate-limited
  probes) as the causes of score movement.
- **Docs publish from release tags.** A new `publish-docs.yml` workflow
  fast-forwards a `docs-live` branch to each stable release tag, so
  docs.mcpscore.dev describes the released engine instead of main (the
  Mintlify app deploys from `docs-live`).

### Fixed

- Docs freshness pass: example CLI outputs regenerated from real 1.9.0 runs
  (the index example claimed 2025-11-25 was the latest spec revision; the
  authenticated-servers partial example carried a 1.2.0-era check count),
  the methodology page no longer calls 2026-07-28 a release candidate in one
  place and final in another, the GitHub Action page's `version` examples no
  longer suggest 0.8.0, a stale readiness anchor is fixed, the index no
  longer repeats its own subtitle as its first sentence, and the rules
  reference intro no longer repeats its frontmatter description.

- **`supportedVersions` covers the negotiated legacy version.** The new LOW
  `protocol_version_supported_versions_include_negotiated` rule judges
  dual-era servers whose `server/discover` response omits the protocol
  version their legacy `initialize` handshake actually negotiated (observed
  in the wild on huggingface.co/mcp, which declares only 2026-07-28 while
  negotiating 2025-11-25). The finding's advice: add the version to
  `supportedVersions`, or disable the legacy lifecycle if it was meant to
  be retired. Deliberately scoped to the one legacy version the audit
  observed — a session negotiates a single version, so the rule proves
  "the negotiated version is listed", never full exhaustiveness. LOW
  because the specification defines `supportedVersions` descriptively
  ("protocol versions the server supports") without an explicit
  completeness MUST — though its own `UnsupportedProtocolVersionError`
  example mixes eras in `supported` — so the omission is treated as a
  consistency finding, not a violation. Modern-only and legacy-only
  servers skip as not-applicable; the check uses the legacy session's own
  negotiated version (`session_protocol_version`), so modern evidence can
  never manufacture the finding.

## [1.9.0] - 2026-08-24

### Added

- **Five modern Streamable HTTP readiness checks.** Four LOW rules require
  missing or contradictory standard request headers to receive HTTP 400 with
  JSON-RPC `-32020` (`HeaderMismatch`): a missing
  `MCP-Protocol-Version`, a missing `Mcp-Method`, and mismatched `Mcp-Name`
  values on `resources/read` and `prompts/get`. The MEDIUM
  `readiness_2026_no_get_stream` rule checks that a modern-only endpoint
  rejects the removed standalone GET stream with HTTP 405. All probes are
  side-effect-free, HTTP-only, and skip when auth or an unimplemented optional
  resource/prompt surface makes the behavior unobservable. The missing-version
  and GET checks also skip dual-era endpoints, whose older-transport
  compatibility is explicitly allowed by the specification. Dual-era
  applicability uses explicit `initialize`-handshake provenance rather than
  inferring it from a version discovered through the modern lifecycle.
  A registry calibration found that 83–97% of judgeable modern-only servers
  fail each header check, so LOW avoids multiplying four correlated early-
  adoption findings into a 12-point HIGH penalty.
- **Sensitive MCP header detection.** The new HIGH
  `tools_mcp_headers_not_sensitive` rule checks the MCP 2026-07-28 guidance
  that passwords, API keys, tokens, and personally identifiable information
  should not be marked with `x-mcp-header`, because network intermediaries can
  observe the resulting values. Its deterministic matcher is deliberately
  conservative: it reports strong credential phrases and high-confidence
  personal or financial identifiers, while excluding ambiguous identifiers
  and common non-secret pagination/token-count fields. Reports identify the
  tool, schema path, header, matched metadata field, and sensitive category;
  they never contain a credential value.
- **Cross-page cache-scope consistency.** The new HIGH
  `pagination_cache_scope_consistent` rule traverses every paginated list
  surface declared by a modern server and enforces the MCP 2026-07-28 MUST
  that all pages of one list request use the same `cacheScope`. It observes
  raw wire fields rather than the SDK model, whose default of `private` would
  otherwise hide an omitted field. Single-page catalogs, legacy-only servers,
  unimplemented optional resource-template listings, and traversals without
  enough complete evidence skip rather than fail. The read-only traversal has
  a 30-second total deadline and a 100-page-per-surface safety bound.
- **Four capability-aware pagination rules.** For `tools/list`,
  `resources/list`, `resources/templates/list`, and `prompts/list`, mcpscore
  now sends a fabricated opaque cursor and checks the MCP pagination
  recommendation—present in every dated revision—that invalid cursors return
  JSON-RPC `-32602` (Invalid params). The probes are read-only and run against the established SDK
  session for legacy and dual-era servers, avoiding false failures from
  stateful servers that require initialization; modern-only servers use the
  stateless probe path. Undeclared capabilities and unavailable observations
  skip rather than fail. Because the resources capability does not separately
  advertise the optional resource-template listing, a `-32601` response from
  `resources/templates/list` also skips only that rule.

### Fixed

- **`security_error_data_leak` now runs.** It read a field (`error_response`)
  that no code path ever produced, so it silently skipped on every audit. It
  now scans the response body the malformed-request probe elicits — the
  request most likely to make a server dump a stack trace, file path, or
  secret — for sensitive-data leaks, and skips as insufficient data only when
  no body was captured (stdio is not applicable). A leaked value is **never
  echoed back into the report** (only the leak type and a count), because the
  report is shareable and echoing the secret would re-leak it. Servers that
  do not leak gain the 2 points they previously never had a chance to earn —
  e.g. DeepWiki 76/85 → 78/87.
- Corrected two stale rule docstrings that quoted an old severity-point scale
  (`10 points (CRITICAL)` → 5, `5 points (MEDIUM)` → 2); the weights are
  `RuleSeverity` (CRITICAL 5 / HIGH 3 / MEDIUM 2 / LOW 1).
- **Malformed-request scoring now has real evidence.** The existing
  `security_malformed_request_handling` rule is backed by a safe raw probe.
  It enforces the JSON-RPC 2.0 Parse error code (`-32700`) as the normative
  requirement, and **deliberately relaxes** one strict-JSON-RPC point: the
  response `id` may be null **or absent** (the id is unknowable when the
  request never parsed, and a registry calibration found conforming servers
  that omit it) — a calibrated interoperability allowance, not full Response
  Object conformance. HTTP status is deliberately not constrained because
  JSON-RPC is transport agnostic. A successful mandatory `server/discover`
  control prevents auth, endpoint, or optional-capability failures from
  becoming false verdicts. The probe streams and bounds the response body
  (16 KB) so a hostile server cannot exhaust memory on the deliberately
  malformed request.
- **Report rule order now matches its documentation.** Rules sort by
  `(group_order, group_name, rule_order, rule_id)` — the tie-breaks the
  attribute docs always promised. Previously the sort key was a single
  integer with no tie-breakers, so the `capabilities` and `security` groups
  (which share a `group_order`) interleaved in report output by import
  order. Groups are now contiguous and the order is deterministic. Scores,
  rule ids, and severities are unchanged — only the order of entries in
  `results` (and the generated rules reference) moves.
- The rule registry now rejects an empty `rule_id` at registration (the
  inherited default made the old check unreachable) and refuses to register
  a retired `rule_id` — retired ids are never reused.

### Removed

- **`BaseRule.sort_order`.** Ordering is collection policy, now computed by
  the internal `rule_sort_key()` at the sort sites, so a subclass override
  can no longer corrupt the sort with a stale key shape. The Python class
  surface is outside the [stability contract](https://docs.mcpscore.dev/stability)
  (which covers the CLI, exit codes, the JSON report schema, and `rule_id`s,
  and explicitly reserves result *positions* for change in any release) —
  but if you imported `sort_order` anyway, sort with
  `(rule.group_order, rule.group_name, rule.rule_order, rule.rule_id)`.
- **`AuditData.error_response`.** A dead constructor field — nothing in the
  repo's history ever produced it, and its last reader
  (`security_error_data_leak`) now scans the malformed-request probe's body
  instead. Removed rather than kept as a phantom (its presence is what
  produced the never-observed-behavior confusion in the first place). The
  Python class surface is outside the stability contract as above; migration:
  drop the kwarg — any code that constructed `AuditData(error_response=...)`
  was setting a value no rule ever read.

## [1.8.0] - 2026-08-20

### Fixed

- **Empty catalogs no longer earn green quality passes.** A successful empty
  tools, prompts, resources, or resource-templates listing now makes per-item
  quality rules skip as not applicable and contribute 0/0. The dedicated
  `tools_at_least_one` rule still judges and fails a complete empty tools
  catalog; unavailable and empty partial listings remain insufficient data.

  The bigger population is servers that never declare a capability at all:
  those previously passed every quality rule for the absent catalog too ("✅ No
  prompts to evaluate"), and now skip the same way. A tools-only server stops
  earning ~24 vacuous prompt/resource/template passes, so scores move on almost
  every server — e.g. DeepWiki 123/132 (93%) → 76/85 (89%). The removed credit
  always scored 100%, so honest percentages are lower for any server that is
  imperfect elsewhere; the points removed were never evidence of anything.
- **Remote-only checks no longer award ten unearned points to stdio
  servers.** TLS, malformed-request handling, error-data-leak, and Streamable
  HTTP transport rules now skip as not applicable for stdio instead of
  returning passing results. Missing observations for remote audits skip as
  insufficient data rather than manufacturing a pass.

## [1.7.0] - 2026-08-19

### Fixed

- **stdio audits now probe the stateless MCP 2026-07-28 lifecycle.** Seven
  transport-independent JSON-RPC probes run on one short-lived, no-handshake
  process through the SDK's cross-platform stdio transport; the five
  HTTP-specific probes remain not applicable. A
  dual-era stdio server is therefore reported and scored as dual-era instead
  of being assigned an unavoidable `protocol_version_latest` failure and a
  misleading readiness result based only on unprobed checks.
- **`protocol_version_latest` now judges observed lifecycle support.** A legacy
  handshake capped at `2025-11-25` passes when gateway probes demonstrate
  `2026-07-28` support, fails when those probes explicitly reject it, and skips
  when the modern gateway could not be observed.
- **Readiness summaries disclose skipped checks.** The CLI qualifies a readiness
  fraction with the number of checks assessed whenever any were skipped, and
  JSON reports expose `readiness.assessed`, `readiness.skipped`, and
  `readiness.total`.

### Changed

- **A partial audit no longer prints a bare `N/N`.** An auth-gated server with a
  correct authorization posture scores `25/25`, which read as a perfect result:
  the caveat printed above it does not travel when someone screenshots or pastes
  the number. The score line now carries the qualifier and the check count
  itself:

  ```
  Audit finished. PARTIAL score: 25/25 from 9 of 68 checks — not comparable to a full audit.
  ```

  The count is main-axis on both sides, matching the score it qualifies;
  readiness reports its own totals on its own line. Full audits are unchanged —
  they still print `Audit finished. Final score: N/M`.

### Added

- **`--package`: score an npm or PyPI package without running it.** Half the MCP
  registry — 9,832 of 20,016 active servers in the 2026-08 crawl — ships as a
  package and speaks stdio, with no URL to point an auditor at.
  `mcpscore --package npm:@scope/server`, `--package npm:name@1.2.3` and
  `--package pypi:name==1.2.3` fetch the registry's published metadata and score
  how the server is *packaged*: whether it resolves, whether a pinned version
  exists, whether the release has been withdrawn (PyPI yank / npm deprecate),
  and whether it declares a source repository, a license and a description.

  **The package is never downloaded and never executed** — no tarball, no wheel,
  no install hook — so this is safe to run against anything, including packages
  you have not reviewed. It therefore says nothing about whether the server
  speaks MCP correctly; run the server with `--stdio` for that.

  **No credential ever reaches a package registry.** The fetch builds a bare
  request and disables client auth, so a caller's `Authorization`, cookies and
  custom headers cannot follow an audit to npm or PyPI — a guarantee that holds
  even when an authenticated client is passed in. The response is read with a
  hard size cap applied *while streaming*, so an oversized or endless document
  is refused rather than buffered.

  Six new rules in a `packaging` group. They are the *only* rules a package
  audit runs, and no server audit runs any of them: the two judge different
  targets, so their scores share no denominator and existing reports are
  unchanged. A dry run against 120 packages listed in the MCP registry measured
  pass rates of 100% (resolves), 99% (version resolves), 95% (not withdrawn),
  93% (license), 83% (repository) and 100% (description) — the pack is lenient
  by design at this stage, with the source-repository check the main
  discriminator. The JSON report gains a `package` block whose `executed: false`
  records what the score is and is not based on.

## [1.6.0] - 2026-08-13

### Fixed

- **The source distribution's tests can be collected.** The sdist shipped
  `tests/` without `scripts/`, so two maintainer-only tests that import from
  `scripts/` failed at collection — pytest could not even start against the
  published archive. Those two files are now excluded from the sdist (they test
  our release tooling, not this package), and every include pattern is anchored,
  which also stops a lone `npm/README.md` being shipped from an otherwise-absent
  subtree. Verified by building the sdist and running its suite inside it.
- **A clean checkout can run `make all`.** `pre-commit` drives the gate but was
  undeclared, so it resolved from whatever happened to be on `PATH` and a fresh
  `uv sync --all-groups` failed with `Failed to spawn: pre-commit`. It is now
  pinned in the dev group. The check target also sets the same `SKIP` as CI, so
  it no longer fails on `main` via the `no-commit-to-branch` hook while claiming
  to mirror CI; the hook still runs on real commits.
- **One CLI test no longer leaves the process.** It called `async_main()`
  against `https://example.com/mcp` without replacing `MCPClient`, so it
  performed real transport detection — measured at 8 live connections on port
  443 — while passing regardless, since it only asserts the welcome banner. It
  now injects the existing mocked client and auditor.
- **The npm wrapper can no longer publish before PyPI.** The npm package is a
  launcher that runs `mcpscore==<version>` through `uvx`/`pipx`, and both
  publish workflows fire on the same release event with no ordering, so npm
  could expose a version whose Python dependency was still propagating — or had
  failed to publish at all. The npm job now waits for the pinned version to appear on the **PyPI simple
  index** — reusing `wait_for_pypi_index` from `scripts/release.py`, because the
  JSON metadata endpoint goes green before the index uv and pip actually
  resolve against. It also refuses to publish unless the release *tag* is plain
  semver and matches **both** the wrapper's own version and its
  `mcpscore.pythonVersion` pin — the latter is what the launcher actually runs,
  so a stale pin would publish a new npm version that starts an old CLI, and
  would make the PyPI wait pass instantly against the already-published old
  version. Pre-releases skip npm version sync, so a pre-release tag still
  carries the previous stable manifest version.
- **An unresponsive server can no longer stall an audit indefinitely.** The MCP
  session was opened without `read_timeout_seconds` (SDK default `None`), so a
  server that accepted a connection and then never answered `tools/list`,
  `resources/list`, `resources/templates/list` or `prompts/list` held the audit
  forever. `MAX_LISTING_PAGES` bounded how many pages could succeed but bounded
  no time, and stdio and SSE have no transport-level read timeout to fall back
  on. Sessions now carry a 60s per-request deadline, and each paginated listing
  has a 180s total budget so page count cannot multiply it. A listing that runs
  out of budget degrades to a partial result — the existing
  `incomplete_listings` behaviour — rather than failing the audit. The `timeout`
  argument to `MCPClient` documented itself as a connection timeout while only
  governing the handshake; its docstring now says so.

### Added

- Three modern Streamable HTTP readiness rules validate security and
  interoperability without invoking tools: invalid foreign `Origin` values must
  receive HTTP 403 (`readiness_2026_origin_validation`), unknown RPC methods
  must receive HTTP 404 with JSON-RPC `-32601`
  (`readiness_2026_unknown_method_error`), and successful requests must return
  `application/json` or `text/event-stream`
  (`readiness_2026_response_content_type`). All three are HIGH. The Origin
  requirement is a spec MUST, and its weight depends on the target: for a
  locally-bound or plain-`http://` server it is the direct DNS-rebinding
  mitigation, while for a remote HTTPS server it is defence in depth. HIGH is a
  single level covering both. The content-type rule reuses existing successful probe
  observations; the other two probes use harmless `tools/list` and invented
  method requests. Network failures and non-HTTP transports skip rather than
  fail.

  Both security probes judge only what they can actually observe. The `Origin`
  probe first sends a control request *without* the foreign header: a lone HTTP
  403 does not prove Origin validation, because 403 is also how an
  access-controlled server refuses everyone, so the check reports
  `not-applicable` unless the control shows the same request would otherwise be
  accepted. The unknown-method probe reports `not-applicable` on 401/403 for the
  same reason — a request that never reached method dispatch says nothing about
  how the server answers an unknown method, and auth-gated servers are healthy.

## [1.5.0] - 2026-08-05

Correctness release, driven by what real servers exposed. Modern-lifecycle
servers now have their identity read from the spec's location (they had none
before, costing five checks each), one failed `tools/list` no longer cascades
into failures across the whole tools pack, and auth-gated servers whose 401
arrives as a status-less SDK error are auditable instead of unreachable.
Reports gain `server_info`; `outputSchema` root types are judged per spec
revision. 81 rules.

### Fixed

- Modern-lifecycle servers now report their identity. `server/discover`
  carries `serverInfo` in the result's `_meta`
  (`io.modelcontextprotocol/serverInfo`) — 2026-07-28 removed the top-level
  field entirely — but the auditor only read the legacy top-level key, so
  every spec-compliant modern server was audited with no server identity at
  all (`server_info` rules judging absent data, and the new `server_info`
  report field always `null`). The `_meta` location is now read first, with
  the legacy top-level key kept as a deliberate fallback for servers that
  mirror the `initialize` shape, and a malformed value at the spec location
  no longer shadows a usable legacy one. Every fixture simulating a
  `server/discover` response emitted the legacy shape too — the modern-only
  and probe unit tests here, and the modern and auth fixtures in the
  acceptance corpus — which is why nothing caught it; all are now
  spec-accurate.

- Tool-quality rules now skip as `insufficient-data` when a server declares
  the tools capability but `tools/list` produces no usable catalog. The
  capability-consistency rule remains the single failure for that broken
  promise, instead of one collection failure cascading across all 16 tools
  rules. On the current specification, the 15 applicable rules represent 45
  severity-weight points — roughly 30 percentage points in the full score.
  Registry dry-run 2026-08-03: 2/436 sampled servers (about 0.5%) had this
  state.
- Auth-gated Streamable HTTP servers whose 401 surfaces as a status-less SDK
  error (e.g. Airtable, whose body parses as a JSON-RPC error) are now
  classified as `UNAUTHORIZED` via a single status-recovery
  POST, instead of falling through to the legacy SSE transport and reporting
  its `405 Method Not Allowed` as the failure. On any 401/403 the SSE
  fallback is skipped entirely and the expected challenge is logged as an
  info line, not a traceback — the credential-free partial audit runs as it
  should. Genuine SSE fallback is preserved for non-auth HTTP failures.

### Added

- JSON reports now include `server_info` with the server-reported `name` and
  `version` (or `null` when unavailable), allowing baselines to distinguish a
  server release change from an mcpscore engine release change and providing
  the live identity needed for future Server Card consistency checks.
- New HIGH version-scoped rule `tools_output_schema_root_object`: on
  revisions 2025-06-18 through 2025-11-25 the schema restricts `outputSchema`
  to `type: "object"` at the root (any-root schemas became legal in
  2026-07-28) — a non-object root on a legacy negotiation breaks clients
  that compile declared schemas relying on that guarantee. Registry dry-run
  2026-08-03: 143/436 sampled servers declare output schemas, zero violate —
  pure forward protection as 2026-07-28 adoption spreads.

### Changed

- `tools_output_schema_valid` no longer requires an object root: from
  2026-07-28 an output schema "can be any valid JSON Schema 2020-12", so a
  modern server declaring an array-rooted schema was a false positive (input
  schemas keep the object-root requirement — that literal persists in every
  revision). The object-root question for 2025-06-18..2025-11-25 now belongs
  exclusively to the new version-scoped rule, so one condition is never
  penalized twice.

## [1.4.0] - 2026-08-03

Catalog polish release: eight new rules — icon validation across all four
catalog surfaces (tools, resources, resource templates, prompts) with strict
URI/data-URI checking, plus resource-template quality checks (MIME types,
annotations, descriptions, display titles) that bring templates to parity
with the resources catalog. 80 rules total.

### Added

- A LOW resource-template quality rule recommends human-readable display
  titles for MCP 2025-06-18+ catalogs.
- Three resource-template quality rules validate declared MIME types and
  annotations, and recommend descriptions that help clients and models
  understand parameterized resources.
- Four MCP 2025-11-25+ catalog rules validate icon source URIs, optional MIME
  types, and optional size tokens consistently across resources, resource
  templates, prompts, and tools. Diagnostics identify only the catalog item
  and icon index, keeping large embedded `data:` payloads out of audit
  reports.

## [1.3.0] - 2026-08-02

Any-language release: local MCP servers in Go, Java, C#, Rust — any runtime —
can now be audited over stdio via `--stdio`, with secret-safe `--env`
configuration. Plus resource-template collection with three new catalog
rules, a new readiness rule for `supportedVersions`, and a tightened
unsupported-version error check.

### Added

- **`--stdio`: audit local MCP servers written in any language.** The flag
  launches an arbitrary stdio command — a compiled Go binary,
  `java -jar server.jar`, `dotnet run --project …` — and audits it exactly
  like a `.py`/`.js` target. It consumes the rest of the command line (the
  server's own flags included), runs the command directly with no shell, and
  pairs with the new repeatable `--env` for server configuration
  (merged over the SDK's minimal default environment; values are never
  logged or reported). `--env NAME=VALUE` sets a value inline for
  non-sensitive config; the value-less `--env NAME` copies the value from
  mcpscore's own environment, keeping secrets off every command line. Library
  consumers get the same via the new `StdioCommand`
  dataclass accepted by `MCPClient.detect_and_connect`. The positional
  `.py`/`.js`/URL target is unchanged.

- Collect and fully paginate MCP resource templates, preserving partial evidence
  and reporting incomplete listings when pagination fails, loops, or exceeds its
  safety bound.
- Three resource-template rules validate RFC 6570 URI-template syntax, unique
  `uriTemplate` identifiers, and non-blank names without reading resources or
  invoking tools.
- New HIGH readiness rule `readiness_2026_supported_versions`: a
  `server/discover` DiscoverResult must name at least one supported protocol
  version (all strings) — the schema requires `supportedVersions: string[]`
  but has no minItems constraint, and an empty list makes version selection
  impossible.

### Changed

- `readiness_2026_unsupported_version_error` now requires the full
  `UnsupportedProtocolVersionError` shape, not just the -32022 code: the
  error's `data` must carry `supported` (a non-empty list of version strings
  to retry with) and `requested`, as the schema requires. A bare -32022 now
  fails with a dedicated message. Era detection is unaffected: the -32022
  code alone still counts as modern-era evidence.

## [1.2.0] - 2026-07-31

Catalog-quality release: sixteen new rules across tools, resources, and
prompts — each validated against the live registry corpus with dedicated
dry-run sweeps before shipping — plus complete pagination of MCP listings
and a rebalance of the tool-title rule.

### Added

- Three resource-catalog rules validate absolute resource URIs, non-blank
  resource names, and non-negative declared byte sizes.
- Four catalog-validation rules check resource MIME types and annotations, plus
  unique and non-blank argument names within prompts.
- Four MCP 2026 tool-schema rules validate `x-mcp-header` names, uniqueness,
  primitive parameter types, and static reachability without invoking tools.
- Two uniqueness rules verify that resource URIs and prompt names remain unique
  across their complete paginated listings.
- Three catalog-usability rules recommend display titles for resources and
  prompts, and descriptions for statically reachable tool input properties.
- Complete paginated collection for tools, resources, and prompts, with cursor
  loop detection and a page safety bound. Listings that could not be fetched
  completely are reported in a new top-level `incomplete_listings` field, and
  uniqueness rules (including the existing `tools_names_unique`) skip as
  insufficient-data instead of judging a partial catalog.

### Changed

- `tools_title_present_in_all` is downgraded HIGH → LOW and scoped to spec
  revisions that define `title` (2025-06-18 and later): the field is optional
  with a spec-defined display fallback to `name`, a registry sweep showed half
  the ecosystem omits it, and servers on earlier revisions cannot declare it
  at all. Aligns with the new resource and prompt title rules. The check now
  also counts missing and whitespace-only titles — previously only a literal
  empty string failed, so absent titles passed silently.

### Fixed

- **The local lint gate now runs the same hooks, at the same versions, as CI.**
  `make lint` used the venv's ruff (floating `>=0.15.20`, resolving to 0.16.0)
  while CI lints through pre-commit, pinned at 0.14.8 — so the two could not
  agree. The gap was not theoretical: 0.14.8 requires a `# noqa: S310` on a
  `urllib.request.Request(...)` line that 0.16.0 reports as an *unused* noqa
  and `ruff --fix` silently deletes. The local gate went green having removed
  exactly what CI demanded. Both are now pinned to 0.16.0 (`.pre-commit-config.yaml`
  and an exact `ruff==` dev dependency, with a comment tying them together),
  and `make lint` runs `pre-commit run --all-files` before its own working-tree
  pass — the hooks catch what CI enforces, the ruff calls catch untracked files
  the hooks cannot see.

- **The release script now waits for the index resolvers actually use.** It
  polled `pypi.org/pypi/mcpscore/<version>/json`, which turns green before the
  *simple index* has propagated — so 1.1.1 printed its smoke test while `uvx`
  still reported "there is no version of mcpscore==1.1.1" for a release that
  was already published. It now additionally waits until
  `pypi.org/simple/mcpscore/` serves the version's files.

## [1.1.1] - 2026-07-29

Follow-up to the 1.1.0 launch release, driven by a full sweep of the 9,723
auditable endpoints in the official MCP registry.

### Added

- **A registry of retired rule IDs** (`mcpscore/rules/retired.py`), rendered as a
  "Retired rules" table in the [rules reference](https://docs.mcpscore.dev/rules/).
  A `rule_id` is a public contract — it appears in stored reports and in CI
  configuration that waives specific rules — so an ID that stops running now has
  a permanent record of when it went and why, instead of silently vanishing from
  the docs. Retired IDs are never reused; a test enforces both that and the
  registry matching the live rule set.

  The accompanying policy (`AGENTS.md`): a rule is retired only when it was
  *wrong*. A rule that is correct but applies to particular spec revisions keeps
  its ID and gains a `min_spec_version`/`max_spec_version` range instead —
  obsolescence is scoping, not deletion.

### Changed

- **The `listChanged` advisories no longer judge features a server does not
  offer.** `capability_prompts_list_changed` and `capability_resources_list_changed`
  failed servers with no prompts or resources at all — 2,798 and 2,582 servers
  respectively in the registry sweep. They now skip as `not-applicable` when
  the capability is absent, and still apply where the feature exists (a server
  with tools that does not announce tool-list changes is still advised). Median
  effect: +0.9 points, 54% of servers.

### Fixed

- **Auth-gated servers that refuse the legacy handshake now get their partial
  audit.** The partial branch only triggered when the *session* ended in
  401/403; a server with no legacy endpoint fails the handshake on something
  else (405 from the SSE fallback is the common shape), so the probes' 401
  observation — and the RFC 9728 metadata already fetched — were discarded and
  the CLI reported "Error connecting". The 2026-07-29 registry sweep put a
  number on it: **708 of 9,723 servers, 29% of all gated servers**. The engine
  now keeps the probe observations when the modern-only attempt declines and
  decides on that evidence; re-running those 708 produced **703 partial
  audits** (mean auth posture 84.4%), the other 5 being genuinely unreachable.
  The reported status is the gate's (401), not whatever ended the session.

- **The release script's smoke test now refreshes uv's package cache.** It
  printed `uvx mcpscore==<version> …`, which fails with "your requirements are
  unsatisfiable" on any machine that had resolved mcpscore before: uv caches the
  PyPI index, so a version published seconds earlier is invisible to it. The
  hint now passes `--refresh-package mcpscore`. Also notes that `npx
  @mcp-box/mcpscore@<version>` delegates to `uvx` and shares the same cache.

## [1.1.0] - 2026-07-28

First stable release. Ships the day the MCP `2026-07-28` revision went final.

### Added

- **`2026-07-28` is now a recognized protocol version** (`MCPProtocolVersion.v2026_07_28`,
  and `MCPProtocolVersion.Latest` now points at it).

### Changed

- **Pinned to the MCP Python SDK `2.0.0` stable** (from `2.0.0rc1`), published
  2026-07-28 alongside the spec revision it implements. The SDK's own notes
  report no API changes between rc1 and stable — the breaking changes all
  landed earlier in the pre-release cycle, and the two we had already absorbed
  (`OAuthClientProvider(timeout=…)` removal, `httpx2`) are unaffected.

  Verified: the full gate passes, and DeepWiki scores **82/90 on both pins with
  byte-identical per-rule results** (all 32 main rules plus all 12 readiness
  rules compared individually, not just the total). The auth-gated path was
  re-checked too — Linear still returns a 25/25 partial audit with all 8
  auth-posture rules scored.

- **The 2026-07-28 revision went final on 2026-07-28 and the spec registry
  flipped with it**: `2026-07-28` DRAFT → CURRENT, `2025-11-25` CURRENT →
  SUPERSEDED. Two consequences:

  - **Fixes a CRITICAL false positive.** `allowed_versions()` deliberately
    excludes draft revisions, so while `2026-07-28` was a draft, a server
    correctly speaking the new revision failed `protocol_version_allowed`
    (CRITICAL, −5). Our own modern-lifecycle fixture was failing it.
  - `protocol_version_latest` (MEDIUM) now expects `2026-07-28`, so servers
    still negotiating `2025-11-25` are marked as behind — accurate, and the
    point of the rule, but it moves every legacy server's score by 2.

- **All spec facts re-verified against the dated final URLs** on publication
  day: changelog and SEP attributions, the Streamable HTTP request-header
  table (`MCP-Protocol-Version` on every POST; `Mcp-Method` on all requests;
  `Mcp-Name` on `tools/call`/`resources/read`/`prompts/get`), the error-code
  allocation policy (`-32020`/`-32021`/`-32022`) and the deprecated-features
  registry (Roots, Sampling, Logging, DCR, `includeContext`, HTTP+SSE). **No
  fact changed from the release candidate** — the RC-era entry was correct.

- **The capability-presence rules now check declared-vs-served consistency**
  instead of demanding every capability. `capability_tools_present`,
  `capability_prompts_present` and `capability_resources_present` cited "servers
  that support X MUST declare the X capability" while failing servers that
  simply do not offer X — penalizing a tools-only server (the median MCP
  server) 10 CRITICAL points for a legitimate design choice. They now compare
  the declaration against what the listing actually returns:

  | declared | served                 | verdict                                                                      |
  |----------|------------------------|------------------------------------------------------------------------------|
  | yes      | yes (incl. empty)      | ✅ pass                                                                       |
  | no       | no                     | ✅ pass — the capability is only required of servers that support the feature |
  | no       | yes                    | ❌ fail — the real spec MUST                                                  |
  | yes      | listing did not answer | ❌ fail — clients will call it and fail                                       |

  Severity stays CRITICAL, because what remains is a genuine MUST violation.

  **These rules only judge a listing the auditor actually attempted.** `tools`,
  `resources` and `prompts` being `None` is ambiguous — the session path lists a
  feature only when the server declares it, and `audit_modern_only` collects
  tools alone from the stateless probe. A rule whose listing never ran now
  skips as `insufficient-data` (see `AuditData.listings_attempted`) instead of
  reading silence as a failed listing, which had cost a modern server declaring
  resources and prompts 10 CRITICAL points (verified on a fixture: 103/123
  before, 103/113 after). On the modern path the attempt is recorded on the
  server's *answer*, not on a usable one — a server that declares tools and
  then fails `tools/list` fails the rule rather than skipping it, while an
  unobservable probe (network error) still skips. The trade-off is stated in
  the rule docstring: serving a feature without declaring it is only caught
  when the listing ran for another reason.

- **`listChanged` rules downgraded from HIGH to LOW** and relabelled as
  advisory. 2025-11-25 §Capabilities: *"Both `subscribe` and `listChanged` are
  optional — servers can support neither, either, or both."* The signal is
  worth keeping (an agent silently works from a stale list without it) but it
  is an mcpscore recommendation, and the `basis` now says so rather than citing
  a spec section that says the opposite.

  Net effect on live servers: DeepWiki 90/101 → 84/90 (89.1% → 93.3%),
  Context7 88/101 → 86/90 (87.1% → 95.6%), mcp-docs 84/101 → 85/90
  (83.2% → 94.4%). Rule count is unchanged at 52; `max_score` falls because
  optional features no longer carry required-level weight.

### Changed

- **Coverage floor raised to 97%, and Codecov now has an explicit config.**
  `fail_under` in `pyproject.toml` and both Codecov statuses (project and
  patch) are pinned to the same 97%, so the local gate and the PR checks fail
  together. Codecov previously used its "auto" target — the base commit's
  coverage — which failed a PR at 98.71% patch against a 98.84% base while the
  project sat above 99%.

### Removed

- **Retired `capability_resources_subscribe` (HIGH) and
  `capability_logging_present` (MEDIUM).** Both scored the *absence* of a
  capability the spec section they cited calls optional — *"Both `subscribe`
  and `listChanged` are optional: servers can support neither, either, or
  both"* (2025-11-25 Resources §Capabilities) — and the 2026-07-28 revision
  goes further: [SEP-2575][sep-2575] removes `resources/subscribe` in favour of
  `subscriptions/listen`, and [SEP-2577][sep-2577] deprecates Logging.

  `capability_logging_present` also contradicted `readiness_2026_deprecated_features`,
  which fails a server for *declaring* `logging`. With readiness promoted into
  the main score for modern and dual-era servers, **no server could pass both**:
  every server in the acceptance corpus failed one or the other.

  Scores are unaffected for servers that already passed these rules; every other
  server gains up to 5 points as `max_score` drops by the same amount. The
  audit now has **52 rules** (40 main + 12 readiness). Both `rule_id`s are
  retired permanently and will never be reused.

### Fixed

- **Corrected two swapped SEP citations.** `server/discover` is introduced by
  [SEP-2575][sep-2575], not SEP-2567 ("Sessionless MCP via Explicit State
  Handles", which explicitly does not introduce it); the removal of
  protocol-level sessions and `Mcp-Session-Id` is [SEP-2567][sep-2567], not
  SEP-2575. The `readiness_2026_server_discover` and
  `readiness_2026_no_session_id` rules reported each other's SEP in their
  message and `details.sep`.
- **`readiness_2026_no_session_id` no longer overstates the requirement.** The
  spec's backward-compatibility section is SHOULD-level ("ignore it, and do not
  mint or echo session IDs"); the message said "must".

[sep-2567]: https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2567
[sep-2575]: https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2575
[sep-2577]: https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2577

## [1.1.0rc1] - 2026-07-27

### Changed

- **Upgraded to MCP Python SDK `2.0.0rc1`** (from `2.0.0b2`). The engine's live
  invariant is unchanged — DeepWiki still scores 90/101 across the same 34
  rules — and the full suite passes on the new pin.
- **Dropped the `timeout=` argument to `OAuthClientProvider`**, which
  `2.0.0rc1` removed from its signature (it also gained `client_metadata_url`
  and `validate_resource_url`). No behaviour change: the browser step was
  already bounded by our own `callback_handler`, which waits on
  `wait_for_callback(flow_timeout_s)` and raises `OAuthFlowError` with our
  message. The SDK argument had been redundant.

- **The CLI welcome line is now `Welcome to mcpscore!`** (lowercase wordmark).
  The brand guidelines spell the name as one lowercase word everywhere, and
  spell this string out verbatim; the CLI was the last place saying "MCPScore".
  The PyPI and npm summaries now both use the guidelines' per-surface copy —
  they had drifted into three different descriptions of the same tool.

### Fixed

- **The auth-gated connection messages no longer claim mcpscore cannot audit
  gated servers.** Both read "MCPScore can only audit publicly accessible
  servers", which stopped being true in 1.1.0b2 when credential-free partial
  audits landed — and it is the text a consumer surfaces when it reports the
  connection failure. They now state the observation only (`The MCP server
  requires authentication (HTTP 401).`); the actionable hint belongs to the
  caller, which knows whether it can carry credentials at all.

## [1.1.0b6] - 2026-07-25

### Added

- **`mcpscore --version`.** It prints `mcpscore <version>` and exits 0 without
  requiring a target, so identifying an installed build no longer means running
  an audit or reading `--json` output. The greeting banner moved after argument
  parsing, so `--version` and `--help` are no longer preceded by it — the
  version line is the only thing written, and scripts can parse it.

### Fixed

- **`auth_challenge_references_metadata` now accepts an unquoted
  `resource_metadata` value.** RFC 7235 §2.1 defines an auth-param value as
  `token / quoted-string`, and a URL contains `:` and `/` — delimiters that are
  not valid `token` characters — so strictly the value must be quoted.
  Deployed servers send it bare anyway (verified against Stripe's MCP endpoint,
  2026-07-25) and clients read it without trouble, so failing the rule reported
  a discovery failure no real client experiences. The parser now reads both
  forms, ending a bare value at the next comma or whitespace. Two related
  corrections in the same parser: parameter names are matched
  case-insensitively (RFC 7235 §2.1), and a name is matched only at a parameter
  boundary, so `xresource_metadata=` is no longer mistaken for
  `resource_metadata=`.

## [1.1.0b5] - 2026-07-25

### Fixed

- **An unreachable authorization server no longer voids the protected-resource
  findings.** The RFC 8414 discovery walk leaves the audited server's origin
  for the authorization server's, and a transport failure there (DNS, refused
  connection, timeout, TLS) propagated out of the auth-metadata probe and
  discarded the RFC 9728 metadata already collected. Six auth rules
  (`auth_protected_resource_metadata`, `auth_authorization_servers_https`,
  `auth_metadata_https`, `auth_scopes_advertised`,
  `auth_server_metadata_present`, `auth_server_metadata_pkce`) then skipped as
  insufficient-data, shrinking `max_score` — so a server advertising a *bogus*
  authorization server scored more leniently than one advertising a working
  one, and `auth_server_metadata_present` skipped itself out of the very score
  it exists to enforce. The walk now records the failure in
  `auth_server_metadata_error` and leaves `auth_server_metadata_present` false,
  keeping the protected-resource findings intact. This covers unusable issuer
  URLs too (an invalid IPv4 literal, a bare IPv6 host): `authorization_servers`
  is server-controlled and only scheme-checked, and those raise `InvalidURL`,
  which does not derive from `HTTPError` — so advertising a malformed issuer
  was a way for a server to skip those six rules out of its own `max_score`.
- A transport error on one RFC 9728 well-known location no longer aborts the
  discovery of the next. When *every* location fails to connect the probe still
  reports `ERROR` (unverified) rather than `UNSUPPORTED` — an unreachable host
  is not evidence that a server publishes no metadata, so the dependent rules
  skip instead of failing it. Locations that could not be contacted are listed
  in the probe's `unreachable_locations`, and the `ERROR` outcome now keeps the
  context it collected (`urls_tried`) instead of reporting the exception alone.
- `auth_server_metadata_error` is now recorded only when *no* authorization-server
  location could be contacted. An issuer answering one location with a 404 is
  reachable and simply publishes nothing there; it previously kept an earlier
  candidate's transport error, misreporting it as unreachable.

## [1.1.0b4] - 2026-07-25

### Added

- **`--oauth`: interactive browser OAuth flow.** mcpscore discovers the
  server's authorization server (RFC 9728 → RFC 8414), registers a client
  dynamically (RFC 7591), opens the browser for the authorization-code +
  PKCE grant, catches the redirect on a loopback listener, and audits with
  the obtained token — which is held in memory only, never written to disk,
  never logged. For authorization servers without dynamic client
  registration (e.g. GitHub's), `--oauth --client-id <id>` uses a
  pre-registered client instead; the failure message suggests this when
  registration is unavailable. `--callback-port` pins the loopback redirect
  port for authorization servers that (against RFC 8252) require the exact
  pre-registered redirect URI.

- **Stability contract published** (`docs/stability.mdx`): what is stable
  from 1.1.0 on (`rule_id` never renamed/reused, report schema versioned via
  `schema_version`, CLI flags and exit codes, credentials never in
  logs/reports) and what evolves by design (the score is ruleset-dependent;
  messages/details/severities may improve in any release).

- **Readiness promotion for modern-lifecycle servers.** A server that
  negotiates the 2026-07-28 lifecycle (era `modern` or `dual-era`) now has
  its readiness points counted in the main score; the readiness block stays
  populated as the breakdown and gains a `counted_in_main` flag. Legacy-only
  servers are unchanged (readiness stays informative), and partial audits
  are never promoted. This is the score migration the methodology doc
  promised for spec-final; every `rule_id` is unchanged.

- **Every rule now cites its primary source.** All 34 rules that predated the
  citation policy carry a `basis` in their result `details` — the MCP
  2025-11-25 spec section (or, where the spec is silent, the best-practice
  basis, labeled as such) verified against the published spec text. The
  readiness rules keep their `sep` citations and the auth rules their RFC
  sections, so every one of the 55 checks now names what it enforces.
  Enforced by a registry test so future rules cannot ship uncited.

## [1.1.0b3] - 2026-07-22

**Pre-release: deeper auth-posture rules on the SDK v2 line.** Published as a
PyPI pre-release only (`uvx --prerelease=allow mcpscore==1.1.0b3 …`); plain
`pip install mcpscore` keeps resolving the stable 0.x line.

### Added

**Deeper auth-posture rules** — the auth-discovery probe now follows the chain
from the RFC 9728 protected-resource metadata to the first authorization
server's RFC 8414 metadata, enabling five new credential-free rules that score
a gated server's authorization surface:

- `auth_server_metadata_pkce` (Security, HIGH): the authorization server
  advertises PKCE with S256 (`code_challenge_methods_supported`), as required
  by the OAuth security BCP (RFC 9700) and the MCP authorization spec.
- `auth_server_metadata_present` (Security, HIGH): the authorization server's
  RFC 8414 metadata is reachable and advertises the authorization and token
  endpoints (OpenID `/.well-known/openid-configuration` is accepted as a
  fallback location).
- `auth_challenge_references_metadata` (Security, MEDIUM): the 401
  `WWW-Authenticate` header carries a `resource_metadata` parameter that points
  at the protected-resource metadata (RFC 9728 §5.1).
- `auth_metadata_https` (Security, MEDIUM): the protected-resource metadata URL
  and its `resource` identifier use HTTPS.
- `auth_scopes_advertised` (Security, LOW): the metadata advertises
  `scopes_supported` so clients can request least privilege.

Like the existing auth-posture rules, all five run credential-free (including
in a partial audit of a gated server) and skip rather than fail when the
document they need is unreachable, avoiding double-counting one defect.

### Fixed

- **Anonymous probes no longer carry any caller-supplied headers.** The
  unauthenticated-behavior probe and the auth-metadata discovery fetches now
  run on a separate HTTP client with none of the `--header` values (previously
  only `Authorization` was stripped): a non-Authorization credential such as an
  API key or cookie could defeat the unauthenticated observation, and RFC 8414
  discovery can leave the server's origin for the authorization server's — no
  caller credential belongs on those requests.
- A malformed `--header` value (e.g. a missing colon) is no longer echoed in
  the error message, which is logged — the value may be a mistyped secret. The
  error now identifies the bad argument by position (`--header #2: …`).
- The "custom header(s)" log line no longer says "for authentication" —
  `--header` is also valid for non-auth headers.
- The report's `authenticated` flag is now set only when an Authorization
  credential was sent (`--token` or an explicit `Authorization` header) —
  previously any custom header marked the audit authenticated.
- The auth-posture rules' `details["basis"]` now carries a per-rule,
  section-level citation (e.g. `RFC 9728 §5.1`) instead of one broad string
  shared across rules, matching the readiness rules' per-rule SEP citations.
- The CLI now releases client resources on every exit path: the modern-only
  and partial-audit early returns and the connection-failure exit previously
  bypassed the cleanup that closes the client's exit stack.
- Auth-posture messages no longer hard-code "401": the WWW-Authenticate and
  challenge-metadata rules report the observed HTTP status (401 or 403), and
  `auth_www_authenticate`'s display name is now "Auth - WWW-Authenticate
  Challenge" (rule_id unchanged).
- A partial audit now distinguishes missing credentials from rejected ones:
  when an Authorization credential was sent (`--token` or an explicit
  non-blank `Authorization` header — the same predicate as the report's
  `authenticated` flag) and the server still answered 401/403, the log and `partial_reason`
  say the credentials were rejected and suggest verifying them, instead of
  advising to pass a token. Non-auth custom headers (e.g. tracing) get the
  missing-credential guidance.
- The unauthenticated auth-posture probe no longer crashes against a server
  that returns a 401 with an RFC 6750 OAuth error body (a JSON object whose
  `error` field is a string like `"invalid_token"`, not a JSON-RPC error
  object). Such a body is now correctly treated as having no JSON-RPC error,
  so the auth-posture rules score normally instead of the probe erroring out.

## [1.1.0b2] - 2026-07-20

**Pre-release: auth-gated audits and new rules on the SDK v2 line.** Published
as a PyPI pre-release only (`uvx --prerelease=allow mcpscore==1.1.0b2 …`); plain
`pip install mcpscore` keeps resolving the stable 0.x line.

### Added

**Authenticated and partial audits of auth-gated servers** — production MCP
servers behind OAuth 2.x can now be audited:

- `--token <TOKEN>` sends `Authorization: Bearer <TOKEN>`; `--header 'Name: Value'`
  (repeatable) sends arbitrary headers for API-key or custom-auth servers. Both
  also read from the `MCPSCORE_TOKEN` environment variable (CI-friendly). Header
  and token values are never logged or written to the report — only an
  `authenticated` boolean is recorded.
- **Partial audit**: an auth-gated (HTTP 401/403) server audited *without* a
  token no longer exits with an error. Instead the observable surface — the
  auth-posture rules, TLS, and transport — is scored, session-dependent rules
  are skipped as `insufficient-data`, and the report is flagged `partial` (with
  `partial_reason`). A partial score is not comparable to a full audit's.
- Report gains `authenticated`, `partial`, and `partial_reason` fields.

**Auth-posture rules** — the first rules that score auth-gated servers (which
previously could not be audited at all). All observations are read-only; the
rules skip as not-applicable for servers that serve anonymous requests:

- New probe `probe_auth_metadata`: fetches RFC 9728 protected resource
  metadata from its well-known locations (path-aware form first, then
  origin root).
- `auth_www_authenticate` (Security, HIGH): 401 responses must carry a
  `WWW-Authenticate` challenge.
- `auth_protected_resource_metadata` (Security, HIGH): the RFC 9728 metadata
  document exists and its `resource` names this server.
- `auth_authorization_servers_https` (Security, HIGH): the metadata lists at
  least one authorization server and every entry uses HTTPS (skipped when the
  metadata document is absent — that is the previous rule's finding).

**Metadata completeness and consistency rules** (2025-11-25 fields; skipped
for servers on older spec revisions):

- `server_websiteurl_present` (Server Info, LOW): `serverInfo.websiteUrl`
  is present.
- `server_icons_present` (Server Info, LOW): the server declares icons and
  every icon `src` is an `https://` or `data:` URI.
- `tools_execution_consistent` (Tools, MEDIUM): tools declaring
  task-augmented execution (`execution.taskSupport` of `optional`/`required`)
  require the server to declare the `tasks` capability.

Spec citations for the auth rules reference the MCP Authorization spec and
RFC 9728; re-verify against the dated spec URL at the 2026-07-28 release.

## [1.1.0b1] - 2026-07-19

**Pre-release: engine migrated to MCP Python SDK v2 (beta).** Published as a
PyPI pre-release only — plain `pip install mcpscore` keeps resolving the stable
0.x line until SDK 2.0 goes stable. Audit output is unchanged: the same live
server audited before and after the migration produces an identical report
(score and all rule results).

### Changed

- Migrated from MCP Python SDK v1 to `mcp==2.0.0b2` (exact pin — SDK
  pre-releases may break each other, so each mcpscore beta pins the SDK beta it
  was verified against).
- HTTP stack switched from `httpx`/`httpx-sse` to `httpx2` (the SDK v2 HTTP
  client) for both the MCP transports and the readiness probes. TLS is now
  validated against the OS trust store (via `truststore`) instead of certifi's
  bundle.
- Report messages and details keep the MCP spec's wire field names (e.g.
  `listChanged`) even though SDK v2 renamed Python attributes to snake_case —
  the report schema is a public contract and does not follow SDK naming.

### Removed

- The `mcp>=1.28.1,<2` / `httpx>=0.28.1,<1` bounds added in 0.9.0 (this
  line tracks SDK v2 directly; the bounds remain correct for the stable 0.x
  line).

## [0.9.0] - 2026-07-19

### Changed

- Bounded runtime dependencies below their upcoming majors (`mcp>=1.28.1,<2`,
  `httpx>=0.28.1,<1`). MCP Python SDK 2.0 (a breaking rework that replaces
  `httpx` with the separate `httpx2` package) is expected to go stable alongside
  the 2026-07-28 spec release; without the bound, fresh installs would resolve to
  it and break. Migration to SDK v2 is planned separately.

## [0.8.0] - 2026-07-10

**Preview of MCP 2026-07-28 support.** This release audits servers on every spec
revision — including the upcoming stateless lifecycle — and reports how ready a
server is for the next revision. The 2026-07-28 spec is a release candidate until
2026-07-28: readiness rules target the RC and their details may change until the
revision is final.

### Added

**Multi-spec-version engine**

- `mcpscore.spec`: a registry of all MCP spec revisions (2024-11-05 → 2026-07-28
  draft) — lifecycle model, publication status, deprecated features, required
  request headers, JSON Schema dialect defaults. Adding a future revision is one
  registry entry; older revisions are never rewritten.
- Rules can declare the spec-version range they apply to
  (`min_spec_version`/`max_spec_version`); outside it they are **skipped** and
  excluded from both earned and maximum score — never failed. Skips appear in the
  report under `skipped_rules` with a reason (`not-applicable`,
  `insufficient-data`, or `requires-modern-support`) and the rule's group.
- Era detection: the report states whether the server was observed to be
  `legacy` (stateful), `modern` (stateless 2026-07-28), or `dual-era`, following
  the spec's own detection guidance.

**Sessionless probe layer**

- Nine read-only HTTP probes observe behavior outside the negotiated session
  (`server/discover`, stateless requests, `_meta` header validation, error-code
  shapes, unauthenticated behavior, session-ID echo, removed methods). Probes
  never invoke `tools/call` — an audit can never trigger tool side effects.
- Probe outcomes are data, never errors: network failures degrade the dependent
  rules to "could not verify" (skipped) instead of failing the server.

**2026-07-28 readiness pack (preview)** — 12 rules scored on an independent
readiness axis (`readiness.score`/`readiness.max_score` in the report), never
mixed into the main score. Includes two legacy-leakage checks that only run
against servers with modern support (`readiness_2026_no_session_id`,
`readiness_2026_removed_methods`). Every rule cites the SEP it enforces.

**Modern-only server support**

- If the legacy `initialize` handshake fails against an HTTP(S) target but the
  server answers 2026-style stateless requests, mcpscore audits it via probes
  (server info, capabilities, and tools extracted from `server/discover` and
  `tools/list` payloads) instead of reporting a connection failure. Exit code 2
  now means "no legacy *and* no modern support".

**Report and CLI**

- JSON report additions (all backward-compatible): `spec` block
  (negotiated/latest/readiness-target versions + era), `readiness` section
  (score, results, skipped count), `skipped_rules`, and `summary.skipped`
  (main-axis only, keeping the summary internally consistent).
- CLI output gains a readiness section separator, and a closing summary with the
  spec/era line and the separate readiness score.
- Documentation site (Mintlify): scoring methodology with per-rule spec
  citations, and a rules reference generated from the rule registry.

### Changed

- `protocol_version_latest` now passes for servers on a revision *newer* than
  the latest final one (e.g. the 2026-07-28 RC) instead of flagging them as
  behind.
- Protocol-version rules read allowed/deprecated/latest versions from the spec
  registry instead of hardcoded lists (no behavior change).
- New runtime dependency: `jsonschema>=4.21` (JSON Schema 2020-12 validation in
  the readiness pack).

### Known preview caveats

- `protocol_version_allowed` fails for servers speaking *only* the 2026-07-28
  draft (it is not a final revision yet); this resolves in 1.0.0 when the spec
  is published and the registry marks it current.
- Probes are HTTP(S)-only in this release; stdio servers get
  `insufficient-data` skips for probe-backed readiness rules.

## [0.7.0] - 2026-07-01

### Added

Five new spec-compliance / completeness rules (all backward-compatible; they
add to the maximum score, so servers are rewarded for more complete metadata):

- `tools_annotations_present` (Features, MEDIUM): tools should declare behavior
  annotations (`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`)
  so clients can reason about a tool's effects. The display-only `title` hint
  does not count.
- `server_instructions_present` (Compliance, LOW): the server should provide
  `instructions` to help clients use it.
- `resources_description_present` (Compliance, MEDIUM): declared resources
  should have a description.
- `prompts_description_present` (Compliance, MEDIUM): declared prompts should
  have a description.
- `prompts_arguments_documented` (Compliance, LOW): every prompt argument
  should have a description.

Resources and prompts are optional capabilities, so their rules pass as
not-applicable when a server offers none — only the quality of what is actually
declared is graded.

## [0.6.0] - 2026-06-16

### Added

- `MCPClient.last_connection_error`: after a failed connect, exposes a
  `ConnectionFailure` describing *why* it failed — distinguishing an
  auth-gated server (HTTP 401/403) or other HTTP error from an unreachable
  host, a timeout, or a non-MCP endpoint, instead of a flat connection failure.
- `ConnectionFailure` (with an actionable `.message`) and the
  `ConnectionErrorReason` enum, both exported from `mcpscore`.
- Connection failures now recover the HTTP status buffered in the transport's
  teardown `ExceptionGroup`, so an authentication wall surfaces as "requires
  authentication (HTTP 401)" rather than "not a valid MCP server". When
  auto-detect tries multiple transports, the most informative failure is
  reported (e.g. a Streamable HTTP 401 over an SSE 405).

## [0.5.1] - 2026-06-13

- Added a [Mission doc](MISSION.md) to give more context for humans and agents.
- Minor fixes and improvements.

## [0.5.0] - 2026-06-11

### Added

- `--json` CLI flag: emits a machine-readable audit report to stdout
  (schema v1) with per-rule results, while logs go to stderr. Designed for
  CI pipelines and automated tooling.
- `RuleResult.rule_id`: results now carry the stable identifier of the rule
  that produced them (stamped by the auditor), plus `RuleResult.to_dict()`
  for serialization.
- `MCPAuditor.get_audit_report()`: returns the full audit
  (score, max_score, summary, per-rule results) as a dictionary.

### Changed

- The CLI now uses argparse: `mcpscore --help` works, and usage errors keep
  exit code 1 (exit code 2 remains reserved for connection failures).
- `get_audit_summary()`'s `by_severity` breakdown is keyed by severity name
  (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) instead of numeric value, matching
  its documented behavior.
- CLI logging is explicitly directed to stderr, keeping stdout clean for
  `--json` output.

## [0.4.0] - 2026-06-10

### Added

- MCP `initialize` handshake verification during connect: a connection now only
  counts as established once the server completes the MCP handshake. Plain
  HTTPS endpoints that are not MCP servers are rejected with
  "Not a valid MCP server (handshake failed)" instead of a false success.
- `MCPClient.initialize()` returns the handshake result cached at connect time
  instead of re-initializing the session.
- TLS version probing: the auditor now reports the actually negotiated TLS
  version (e.g. `TLSv1.3`) instead of a hardcoded value.
- `CapabilityToolsPresentRule`, `ToolsNamesUniqueRule`, and
  `ToolsNamesValidFormatRule` are now exported from `mcpscore.rules`.

### Changed

- **Python 3.11+ is now supported** (previously 3.13+ only). CI tests against
  3.11, 3.12, and 3.13 on Linux, macOS, and Windows.
- `SSETransportSupportRule` replaced by `StreamableHTTPTransportRule`: the MCP
  specification deprecated standalone SSE in favor of Streamable HTTP, so the
  rule now rewards Streamable HTTP and flags SSE-only servers with migration
  advice (previously it did the opposite).
- Tool schema validation aligned with the MCP specification / JSON Schema:
  `title`, `properties`, and `required` are optional (zero-argument tools are
  valid), top-level `anyOf`/`oneOf`/`allOf`/`$ref` schemas are accepted, and
  properties without a `type` (enum/`$ref`) are valid.
- `outputSchema` is optional per the MCP specification: tools without one are
  no longer penalized; only declared output schemas are validated.
- `AuditData.transport_type` is typed as `MCPTransportType | None`
  (previously `str | None`).

### Fixed

- Failed connection attempts are torn down immediately on their own exit
  stack; previously they leaked into the client lifecycle and could re-raise
  buffered transport errors during `cleanup()`.
- A `CancelledError` leaked by the MCP SDK transport's task group (e.g. when
  the endpoint is not an MCP server) is treated as a failed connection
  instead of escaping to the caller.
- The CLI now always calls `client.cleanup()`, including when the audit
  raises (previously connections leaked on error paths).

## [0.3.0] - 2026-06-08

### Added

- First public release on [PyPI](https://pypi.org/project/mcpscore/).
- Streamable HTTP and SSE transports with automatic transport detection
  (in addition to STDIO for local servers).
- Security rules: TLS enabled, malformed request handling, error data leaks.
- Transport rule: SSE transport support detection.
- Tools rules: unique names and valid name format checks.

[Unreleased]: https://github.com/mcp-box/mcpscore/compare/v1.40.0...HEAD
[1.40.0]: https://github.com/mcp-box/mcpscore/compare/v1.39.0...v1.40.0
[1.39.0]: https://github.com/mcp-box/mcpscore/compare/v1.38.0...v1.39.0
[1.38.0]: https://github.com/mcp-box/mcpscore/compare/v1.37.0...v1.38.0
[1.37.0]: https://github.com/mcp-box/mcpscore/compare/v1.36.0...v1.37.0
[1.36.0]: https://github.com/mcp-box/mcpscore/compare/v1.35.0...v1.36.0
[1.35.0]: https://github.com/mcp-box/mcpscore/compare/v1.34.1...v1.35.0
[1.34.1]: https://github.com/mcp-box/mcpscore/compare/v1.34.0...v1.34.1
[1.34.0]: https://github.com/mcp-box/mcpscore/compare/v1.33.0...v1.34.0
[1.33.0]: https://github.com/mcp-box/mcpscore/compare/v1.32.0...v1.33.0
[1.32.0]: https://github.com/mcp-box/mcpscore/compare/v1.31.2...v1.32.0
[1.31.2]: https://github.com/mcp-box/mcpscore/compare/v1.31.1...v1.31.2
[1.31.1]: https://github.com/mcp-box/mcpscore/compare/v1.31.0...v1.31.1
[1.31.0]: https://github.com/mcp-box/mcpscore/compare/v1.30.0...v1.31.0
[1.30.0]: https://github.com/mcp-box/mcpscore/compare/v1.29.1...v1.30.0
[1.29.1]: https://github.com/mcp-box/mcpscore/compare/v1.29.0...v1.29.1
[1.29.0]: https://github.com/mcp-box/mcpscore/compare/v1.28.0...v1.29.0
[1.28.0]: https://github.com/mcp-box/mcpscore/compare/v1.27.0...v1.28.0
[1.27.0]: https://github.com/mcp-box/mcpscore/compare/v1.26.1...v1.27.0
[1.26.1]: https://github.com/mcp-box/mcpscore/compare/v1.26.0...v1.26.1
[1.26.0]: https://github.com/mcp-box/mcpscore/compare/v1.25.0...v1.26.0
[1.25.0]: https://github.com/mcp-box/mcpscore/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/mcp-box/mcpscore/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/mcp-box/mcpscore/compare/v1.22.2...v1.23.0
[1.22.2]: https://github.com/mcp-box/mcpscore/compare/v1.22.1...v1.22.2
[1.22.1]: https://github.com/mcp-box/mcpscore/compare/v1.22.0...v1.22.1
[1.22.0]: https://github.com/mcp-box/mcpscore/compare/v1.21.2...v1.22.0
[1.21.2]: https://github.com/mcp-box/mcpscore/compare/v1.21.1...v1.21.2
[1.21.1]: https://github.com/mcp-box/mcpscore/compare/v1.21.0...v1.21.1
[1.21.0]: https://github.com/mcp-box/mcpscore/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/mcp-box/mcpscore/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/mcp-box/mcpscore/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/mcp-box/mcpscore/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/mcp-box/mcpscore/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/mcp-box/mcpscore/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/mcp-box/mcpscore/compare/v1.14.2...v1.15.0
[1.14.2]: https://github.com/mcp-box/mcpscore/compare/v1.14.1...v1.14.2
[1.14.1]: https://github.com/mcp-box/mcpscore/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/mcp-box/mcpscore/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/mcp-box/mcpscore/compare/v1.12.1...v1.13.0
[1.12.1]: https://github.com/mcp-box/mcpscore/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/mcp-box/mcpscore/compare/v1.11.2...v1.12.0
[1.11.2]: https://github.com/mcp-box/mcpscore/compare/v1.11.1...v1.11.2
[1.11.1]: https://github.com/mcp-box/mcpscore/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/mcp-box/mcpscore/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/mcp-box/mcpscore/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/mcp-box/mcpscore/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/mcp-box/mcpscore/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/mcp-box/mcpscore/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/mcp-box/mcpscore/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/mcp-box/mcpscore/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/mcp-box/mcpscore/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/mcp-box/mcpscore/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/mcp-box/mcpscore/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/mcp-box/mcpscore/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/mcp-box/mcpscore/compare/v1.1.0rc1...v1.1.0
[1.1.0rc1]: https://github.com/mcp-box/mcpscore/compare/v1.1.0b6...v1.1.0rc1
[1.1.0b6]: https://github.com/mcp-box/mcpscore/compare/v1.1.0b5...v1.1.0b6
[1.1.0b5]: https://github.com/mcp-box/mcpscore/compare/v1.1.0b4...v1.1.0b5
[1.1.0b4]: https://github.com/mcp-box/mcpscore/compare/v1.1.0b3...v1.1.0b4
[1.1.0b3]: https://github.com/mcp-box/mcpscore/compare/v1.1.0b2...v1.1.0b3
[1.1.0b2]: https://github.com/mcp-box/mcpscore/compare/v1.1.0b1...v1.1.0b2
[1.1.0b1]: https://github.com/mcp-box/mcpscore/compare/v0.9.0...v1.1.0b1
[0.9.0]: https://github.com/mcp-box/mcpscore/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/mcp-box/mcpscore/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/mcp-box/mcpscore/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/mcp-box/mcpscore/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/mcp-box/mcpscore/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/mcp-box/mcpscore/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/mcp-box/mcpscore/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mcp-box/mcpscore/releases/tag/v0.3.0
