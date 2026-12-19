# Changelog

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
