# Changelog

## 0.13.2

- Add Aho-Corasick denylist indexing and zero-degradation pure-offset caching (`#24`): accelerate literal and regex-anchor denylist matching across `src/pii/filters.ts`, `src/pii/detect.ts`, `src/secrets/detect.ts`, and `src/masking/tools-sanitizer.ts` with UTF-16LE text hashing, HMAC-keyed secrets caching, full-span detector deduplication, and `configRevision` / `{cache: false}` propagation across `/api/mask` and privacy inspection routes without altering masking semantics.
- Fix multiline SSE `data:` placeholder restoration in Responses streams (`#26`): accumulate folded `data:` lines per complete SSE event (handling `LF`, `CRLF`, bare `CR`, and split `CRLF` across reads) before restoring request-local placeholders so finalized message items do not retain unmasked tokens.
- Unify multiline SSE frame parsing and EOF boundary handling across OpenAI Responses, OpenAI Chat Completions, and Anthropic Messages (`#27`): introduce shared `src/protocols/sse/frame-parser.ts`, bring multiline `data:` restoration to OpenAI Chat and Anthropic streams while keeping unmodified events byte-for-byte intact (preserving large integers and `id:`/`retry:` metadata), and fix EOF flush separation for unterminated frames and dangling headers.

## 0.13.1

- Sync upstream `v0.13.1` serialized JSON function-call argument masking (`#279`): trim findings to JSON string and number boundaries so escaped newlines, partial Unicode escapes, trailing quotes, and multi-token spans keep valid JSON while preserving `stable_hash`, irreversible secret precedence, and restore-only part isolation in outbound remasking.
- Sync upstream `v0.13.1` earlier tool-call scanning (`#276`): scan `local_shell_call`/`shell_call` `env` values (escaping `.` and brackets in span paths), `web_search_call.action.url`/`pattern`, negative/numeric function-call arguments (quoting sequential, `stable_hash`, and irreversible bare placeholders), and long integer leaves in Anthropic `tool_use` inputs.
- Sync upstream `v0.13.1` credit-card detection next to adjacent digits (`b1a3a35`) in `detector/detector/deterministic.py` while keeping CJK-adjacent IPv4/IPv6 rules and the `<3` colon digit guard intact.
- Add `#278` Anthropic placeholder-integrity regression coverage confirming `createOutboundRemasker` keeps `[[TYPE_ID]]` and `stable_hash` placeholders intact when a known value matches a placeholder type name.
- Backport and harden runtime false-positive & proxy fixes: exempt benign lowercase dotted/snake_case code identifiers and safe lowercase relative source paths from `COMMON_SECRET` only, add identifier boundary guards and benign `sk_`/`sk-` identifier filtering for `API_KEY_SK`/`API_KEY_AWS`/`API_KEY_GITHUB`, and switch `codexRoutes.all("/*")` passthrough to `fetchWithTransientRetry` with compression header stripping, null-body status handling, and 502/504 upstream error responses.

## 0.13.0

- Sync upstream `v0.13.0` history tool-call scanning (`#260`, `#257`, `#271`): scan replayed OpenAI `tool_calls` / legacy `function_call` arguments, Anthropic `tool_use` inputs, and Responses tool-call payloads (`code`, `command`/`commands`, `diff`, `logs`, `query`/`queries`, `refusal`), decode safe `\uXXXX` escapes in cut-off arguments, and keep the `Bearer ` prefix when redacting `BEARER_TOKEN`.
- Sync upstream `v0.13.0` full known-value extension in tool calls (`#273`, `#274`) while keeping `pasteguard-zh` placeholder protection, `stable_hash`, and irreversible secret boundaries intact.
- Sync upstream `v0.13.0` Codex privacy protection (`#270`, `#271`): strip project folder and git remotes (`workspaces`) from `client_metadata["x-codex-turn-metadata"]` and drop the `x-codex-turn-metadata` header.
- Sync upstream `v0.13.0` stability and compatibility fixes: replace unpaired UTF-16 surrogates via `toWellFormed()` before detector calls (`#272`), accept Anthropic server-defined tools with dated types such as `web_search_*` (`#267`), and clarify in `masking.placeholder_instruction` that reversible placeholders work in files, commands, and tool calls (`#268`).
- Harden OpenAI and Anthropic stream transformers to preserve `usage`/`logprobs` frames and legacy `function_call` argument deltas, and flush buffered Anthropic text tails before `message_delta`/`message_stop` when `content_block_stop` is omitted (`#263`, `#264`, `#271`).
- Fix CJK-adjacent IPv4 and IPv6 detection in `detector/detector/deterministic.py` (upstream `#253`/`#256`) using ASCII boundaries plus a digit guard so scope operators such as `DB::查询` are not misclassified as IPv6.

## 0.12.0

- Sync upstream `v0.12.0` opt-in `masking.placeholder_instruction` (adapted for `[[TYPE_ID]]` and reversible placeholders only) to reduce rewritten or abbreviated placeholders in model replies.
- Sync upstream `v0.12.0` opt-in `masking.denylist_scan_roles` so literal/regex denylist rules can cover roles outside `pii_detection.scan_roles` independently.
- Disable Bun idle timeout dynamically while SSE responses stream and restore the configured base timeout (up to 255s) afterward so both long streams and slow non-streaming reasoning requests stay intact.
- Add OCI `org.opencontainers.image.source` label pointing to `kelinpan0524-cell/pasteguard-zh`.
- Document `PASTEGUARD_HASH_SALT` for `stable_hash` deployments and emit a startup warning when `stable_hash` is active without a fixed salt.

## 0.11.0

- Add a Chinese privacy panel for saved balanced and strict policies and one-time approval of a public price.
- Add read-only Bun CLI commands for privacy status and type counts from stdin.

## 0.10.0

- Detect labeled customer and supplier codes and more Chinese purchase price and cost formats in text and tables.
- Extend strict-mode coverage for sales prices and margins. The default policy is unchanged.
- Distinguish product and OE identifiers from commercial fields. Ambiguous or malformed tables still require manual review.
