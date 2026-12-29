import type { MaskingConfig } from "../config";
import type { RestoreContexts } from "./restorer";

// Use [[TYPE_ID]] instead of a real placeholder because providers such as the Responses API
// may echo instructions back and PasteGuard would restore a real placeholder to private data.
export const PLACEHOLDER_INSTRUCTION =
  "This conversation contains placeholders in the form [[TYPE_ID]] that stand for private data. When you refer to that data, copy the placeholder exactly as written, including both pairs of square brackets and the exact suffix. Use them in files, commands, and tool calls like the real values: the real value is filled in before anything is written or run. Never shorten, reformat, translate, replace with an index number, or invent placeholders.";

/**
 * Adds the placeholder preservation note to an upstream masked request when
 * `masking.placeholder_instruction` is enabled and reversible placeholders exist.
 */
export function addPlaceholderInstruction<TRequest>(
  request: TRequest,
  appendSystemText: (request: TRequest, text: string) => TRequest,
  config: MaskingConfig,
  contexts: RestoreContexts,
): TRequest {
  if (!config.placeholder_instruction) return request;

  const hasPlaceholders = [contexts.piiContext, contexts.secretsContext].some(
    (context) => context && Object.keys(context.mapping).length > 0,
  );
  return hasPlaceholders ? appendSystemText(request, PLACEHOLDER_INSTRUCTION) : request;
}
