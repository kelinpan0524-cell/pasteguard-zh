# Changelog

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
