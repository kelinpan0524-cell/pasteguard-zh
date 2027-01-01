/**
 * OpenAI request extractor for format-agnostic masking
 *
 * Extracts text content from OpenAI-format requests and responses,
 * enabling the core masking service to work without knowledge of
 * the specific request structure.
 *
 * For OpenAI, system prompts are regular messages with role "system",
 * so no special handling is needed.
 */

import {
  createOutboundRemasker,
  type OutboundRemasker,
  type PlaceholderContext,
  restorePlaceholders,
} from "../../masking/context";
import type { OpenAIRequest, OpenAIResponse } from "../../providers/openai/types";
import type { OpenAIContentPart } from "../../utils/content";
import type { Span } from "../conflict-resolver";
import type { MaskedSpan, RequestExtractor, TextSpan } from "../types";

function unmaskContent(
  content: OpenAIResponse["choices"][number]["message"]["content"],
  context: PlaceholderContext,
  formatValue?: (original: string) => string,
) {
  if (typeof content === "string") {
    return restorePlaceholders(content, context, formatValue);
  }

  if (Array.isArray(content)) {
    return content.map((part: OpenAIContentPart) => {
      if (part.type === "text" && typeof part.text === "string") {
        return {
          ...part,
          text: restorePlaceholders(part.text, context, formatValue),
        };
      }

      return part;
    });
  }

  return content;
}

function unmaskToolCalls(
  toolCalls: unknown[],
  context: PlaceholderContext,
  formatValue?: (original: string) => string,
): unknown[] {
  return toolCalls.map((toolCall) => {
    if (typeof toolCall !== "object" || toolCall === null || !("function" in toolCall)) {
      return toolCall;
    }

    return { ...toolCall, function: unmaskFunctionCall(toolCall.function, context, formatValue) };
  });
}

function unmaskFunctionCall(
  functionCall: unknown,
  context: PlaceholderContext,
  formatValue?: (original: string) => string,
): unknown {
  if (
    typeof functionCall !== "object" ||
    functionCall === null ||
    !("arguments" in functionCall) ||
    typeof functionCall.arguments !== "string"
  ) {
    return functionCall;
  }

  return {
    ...functionCall,
    arguments: restorePlaceholders(functionCall.arguments, context, (original) =>
      JSON.stringify(formatValue ? formatValue(original) : original).slice(1, -1),
    ),
  };
}

function findJsonStringEnd(serialized: string, start: number): number {
  let index = start + 1;
  while (index < serialized.length) {
    if (serialized[index] === '"') return index;
    if (serialized[index] === "\\") index++;
    index++;
  }
  return -1;
}

function decodeJsonStringToken(
  token: string,
): { decoded: string; rawBoundaries: number[] } | undefined {
  let decoded: unknown;
  try {
    decoded = JSON.parse(token);
  } catch {
    return undefined;
  }
  if (typeof decoded !== "string") return undefined;

  const rawBoundaries = [1];
  let rawIndex = 1;
  while (rawIndex < token.length - 1) {
    if (token[rawIndex] === "\\") {
      rawIndex += token[rawIndex + 1] === "u" ? 6 : 2;
    } else {
      rawIndex++;
    }
    rawBoundaries.push(rawIndex);
  }

  return rawBoundaries.length === decoded.length + 1 ? { decoded, rawBoundaries } : undefined;
}

function remaskJsonStringToken(token: string, remasker: OutboundRemasker): string {
  const decodedToken = decodeJsonStringToken(token);
  if (!decodedToken) return token;

  const matches = remasker.findMatches(decodedToken.decoded);
  if (matches.length === 0) return token;

  const parts: string[] = [];
  let rawIndex = 0;
  for (const match of matches) {
    const rawStart = decodedToken.rawBoundaries[match.start];
    const rawEnd = decodedToken.rawBoundaries[match.end];
    parts.push(token.slice(rawIndex, rawStart), JSON.stringify(match.placeholder).slice(1, -1));
    rawIndex = rawEnd;
  }
  parts.push(token.slice(rawIndex));
  return parts.join("");
}

function isJsonWhitespace(character: string | undefined): boolean {
  return character === " " || character === "\t" || character === "\n" || character === "\r";
}

function findJsonNumberEnd(serialized: string, start: number): number {
  const previous = serialized[start - 1];
  if (
    start > 0 &&
    previous !== "[" &&
    previous !== "," &&
    previous !== ":" &&
    !isJsonWhitespace(previous)
  ) {
    return -1;
  }

  const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(serialized.slice(start));
  if (!match) return -1;

  const end = start + match[0].length;
  const next = serialized[end];
  return end === serialized.length ||
    next === "," ||
    next === "]" ||
    next === "}" ||
    isJsonWhitespace(next)
    ? end
    : -1;
}

function remaskSerializedJsonValues(serialized: string, remasker: OutboundRemasker): string {
  const parts: string[] = [];
  let copyFrom = 0;
  let scanIndex = 0;

  while (scanIndex < serialized.length) {
    const character = serialized[scanIndex];
    if (character !== '"') {
      const numberEnd =
        character === "-" || (character >= "0" && character <= "9")
          ? findJsonNumberEnd(serialized, scanIndex)
          : -1;
      if (numberEnd !== -1) {
        const token = serialized.slice(scanIndex, numberEnd);
        const placeholder = remasker.exactMap.get(token);
        if (placeholder) {
          parts.push(serialized.slice(copyFrom, scanIndex), JSON.stringify(placeholder));
          copyFrom = numberEnd;
        }
        scanIndex = numberEnd;
        continue;
      }
      scanIndex++;
      continue;
    }

    const end = findJsonStringEnd(serialized, scanIndex);
    if (end === -1) {
      const closedToken = `${serialized.slice(scanIndex)}"`;
      const remasked = remaskJsonStringToken(closedToken, remasker);
      if (remasked !== closedToken) {
        parts.push(serialized.slice(copyFrom, scanIndex), remasked.slice(0, -1));
        copyFrom = serialized.length;
      }
      break;
    }

    const token = serialized.slice(scanIndex, end + 1);
    const remasked = remaskJsonStringToken(token, remasker);
    if (remasked !== token) {
      parts.push(serialized.slice(copyFrom, scanIndex), remasked);
      copyFrom = end + 1;
    }
    scanIndex = end + 1;
  }

  if (parts.length === 0) return serialized;
  parts.push(serialized.slice(copyFrom));
  return parts.join("");
}

interface ArgumentLeaf {
  start: number;
  end: number;
  text: string;
}

/**
 * String and number value leaves of serialized tool-call arguments, in
 * document order, or undefined when the arguments are not valid JSON.
 * Object keys are not leaves, matching the Anthropic tool_use walk.
 */
function argumentLeaves(serialized: string, includeKeys = false): ArgumentLeaf[] | undefined {
  try {
    JSON.parse(serialized);
  } catch {
    return undefined;
  }

  const leaves: ArgumentLeaf[] = [];
  let index = 0;
  while (index < serialized.length) {
    const character = serialized[index];
    if (character === '"') {
      const end = findJsonStringEnd(serialized, index);
      if (end === -1) return undefined;
      let next = end + 1;
      while (isJsonWhitespace(serialized[next])) next++;
      if (includeKeys || serialized[next] !== ":") {
        const decoded = decodeJsonStringToken(serialized.slice(index, end + 1));
        if (decoded?.decoded) {
          leaves.push({ start: index, end: end + 1, text: decoded.decoded });
        }
      }
      index = end + 1;
      continue;
    }
    if (character === "-" || (character >= "0" && character <= "9")) {
      const end = findJsonNumberEnd(serialized, index);
      if (end !== -1) {
        leaves.push({ start: index, end, text: serialized.slice(index, end) });
        index = end;
        continue;
      }
    }
    index++;
  }
  return leaves;
}

/**
 * Masks what the findings cover in each string and number of serialized JSON, so that it stays valid.
 *
 * @param items - Findings without overlaps
 * @param mask - Returns the placeholder for a decoded text; `isPart` tells that the finding covers other keys or values too
 * @returns undefined when the text is not JSON
 */
export function maskSerializedJson<T extends Span>(
  serialized: string,
  items: T[],
  mask: (text: string, item: T, isPart: boolean) => string,
): string | undefined {
  const tokens = argumentLeaves(serialized, true);
  if (!tokens) return undefined;

  const sorted = [...items].sort((a, b) => a.start - b.start);
  let next = 0;
  let result = "";
  let copyFrom = 0;
  for (const { start, end } of tokens) {
    while (next < sorted.length && sorted[next].end <= start) next++;
    if (next >= sorted.length || sorted[next].start >= end) continue;

    // A number with a placeholder has to become a string.
    const isString = serialized[start] === '"';
    const string = isString ? serialized.slice(start, end) : `"${serialized.slice(start, end)}"`;
    const offset = isString ? start : start - 1;
    const decodedToken = decodeJsonStringToken(string);
    if (!decodedToken) continue;
    const { decoded, rawBoundaries: boundaries } = decodedToken;
    let boundary = 0;
    let masked = "";
    let maskedTo = 0;
    for (let i = next; i < sorted.length && sorted[i].start < end; i++) {
      const item = sorted[i];
      const lastEnd = boundary;
      while (boundary < boundaries.length && boundaries[boundary] < item.start - offset) boundary++;
      if (boundary >= boundaries.length) break;
      // A letter whose escape is found only in part belongs to the finding, a line break does not.
      if (item.start > start && boundaries[boundary] > item.start - offset) {
        const before = decoded.slice(Math.max(lastEnd, boundary - 2), boundary);
        boundary -= /\p{L}$/u.exec(before)?.[0].length ?? 0;
      }
      const first = boundary;
      while (boundary + 1 < boundaries.length && boundaries[boundary + 1] <= item.end - offset) {
        boundary++;
      }
      if (boundary === first) continue;
      const beforeOutside = item.start < start ? serialized.slice(item.start, start) : "";
      const afterOutside = item.end > end ? serialized.slice(end, item.end) : "";
      const isPart = [beforeOutside, afterOutside].some((outside) => /[^\s[\]{}:,]/.test(outside));
      const placeholder = mask(decoded.slice(first, boundary), item, isPart);
      masked += string.slice(maskedTo, boundaries[first]) + placeholder;
      maskedTo = boundaries[boundary];
    }
    if (maskedTo === 0) continue;
    result += serialized.slice(copyFrom, start) + masked + string.slice(maskedTo);
    copyFrom = end;
  }
  return result + serialized.slice(copyFrom);
}

/**
 * Decodes `\uXXXX` escapes of one string token whose character can stand unescaped.
 */
function decodeSafeStringToken(token: string): string {
  const contentEnd = token.length - 1;
  const hex4At = (start: number): number | undefined => {
    if (start + 4 > contentEnd) return undefined;
    const hex = token.slice(start, start + 4);
    return /^[0-9a-fA-F]{4}$/.test(hex) ? Number.parseInt(hex, 16) : undefined;
  };

  let decoded = '"';
  let index = 1;
  while (index < contentEnd) {
    if (token[index] !== "\\") {
      decoded += token[index];
      index++;
      continue;
    }
    const code = token[index + 1] === "u" ? hex4At(index + 2) : undefined;
    if (code === undefined) {
      decoded += token.slice(index, Math.min(index + 2, contentEnd));
      index += 2;
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const low =
        token[index + 6] === "\\" && token[index + 7] === "u" ? hex4At(index + 8) : undefined;
      if (low !== undefined && low >= 0xdc00 && low <= 0xdfff) {
        decoded += String.fromCharCode(code, low);
        index += 12;
        continue;
      }
    }
    const safe =
      code >= 0x20 && code !== 0x22 && code !== 0x5c && !(code >= 0xd800 && code <= 0xdfff);
    decoded += safe ? String.fromCharCode(code) : token.slice(index, index + 6);
    index += 6;
  }
  return `${decoded}"`;
}

/**
 * For arguments that are not valid JSON, decodes safe `\uXXXX` escapes inside
 * string tokens (including cut-off trailing strings) so escapes cannot hide secrets.
 */
function decodeSafeUnicodeEscapes(serialized: string): string {
  const parts: string[] = [];
  let copyFrom = 0;
  let index = 0;
  while (index < serialized.length) {
    if (serialized[index] !== '"') {
      index++;
      continue;
    }
    const end = findJsonStringEnd(serialized, index);
    if (end === -1) {
      const decoded = decodeSafeStringToken(`${serialized.slice(index)}"`).slice(0, -1);
      return parts.join("") + serialized.slice(copyFrom, index) + decoded;
    }
    const token = serialized.slice(index, end + 1);
    const decoded = decodeSafeStringToken(token);
    if (decoded !== token) {
      parts.push(serialized.slice(copyFrom, index), decoded);
      copyFrom = end + 1;
    }
    index = end + 1;
  }
  if (parts.length === 0) return serialized;
  parts.push(serialized.slice(copyFrom));
  return parts.join("");
}

// Matches sequential (`[[TYPE_1]]`), stable_hash (`[[TYPE_6hex]]` / `[[TYPE_10hex]]`),
// and irreversible (`[REDACTED_TYPE]`) placeholders while rejecting lowercase or ID-less brackets.
const BARE_PLACEHOLDER_RE =
  /^(?:\[\[[A-Z][A-Z0-9_]*_(?:\d+|[0-9a-f]{6,10})\]\]|\[REDACTED_[A-Z][A-Z0-9_]*\])/;

/** Quotes reversible or irreversible placeholders left bare outside JSON strings. */
function quoteBarePlaceholders(serialized: string): string {
  const parts: string[] = [];
  let copyFrom = 0;
  let index = 0;
  while (index < serialized.length) {
    if (serialized[index] === '"') {
      const end = findJsonStringEnd(serialized, index);
      if (end === -1) break;
      index = end + 1;
      continue;
    }
    const match = BARE_PLACEHOLDER_RE.exec(serialized.slice(index));
    if (match) {
      // A masked negative number leaves "-[[X]]"; quoting only the
      // placeholder would give -"[[X]]", still invalid JSON. Keep the
      // sign inside the quoted placeholder.
      const sign =
        serialized[index - 1] === "-" && /[:[,\s]/.test(serialized[index - 2] ?? ":") ? "-" : "";
      parts.push(serialized.slice(copyFrom, index - sign.length), `"${sign}${match[0]}"`);
      index += match[0].length;
      copyFrom = index;
      continue;
    }
    index++;
  }
  if (parts.length === 0) return serialized;
  parts.push(serialized.slice(copyFrom));
  return parts.join("");
}

export function maskedArguments(
  original: string,
  basePath: string,
  maskedByPath: Map<string, string>,
): string | undefined {
  const leaves = argumentLeaves(original);
  if (!leaves) {
    const masked = maskedByPath.get(basePath);
    if (
      masked === undefined ||
      masked === original ||
      masked === decodeSafeUnicodeEscapes(original)
    ) {
      return undefined;
    }
    return quoteBarePlaceholders(masked);
  }
  const parts: string[] = [];
  let copyFrom = 0;
  let changed = false;
  leaves.forEach((leaf, leafIdx) => {
    const masked = maskedByPath.get(`${basePath}#${leafIdx}`);
    if (masked === undefined || masked === leaf.text) return;
    parts.push(original.slice(copyFrom, leaf.start), JSON.stringify(masked));
    copyFrom = leaf.end;
    changed = true;
  });
  if (!changed) {
    // Responses scans arguments as one raw span (so known values can be
    // extended across it); quoting bare placeholders keeps a masked
    // numeric value such as {"card":[[CREDIT_CARD_1]]} valid JSON.
    const masked = maskedByPath.get(basePath);
    if (masked === undefined || masked === original) return undefined;
    return quoteBarePlaceholders(masked);
  }
  parts.push(original.slice(copyFrom));
  return parts.join("");
}

export function remaskOpenAIToolCallArguments(
  request: OpenAIRequest,
  contexts: readonly (PlaceholderContext | undefined)[],
): OpenAIRequest {
  const remasker = createOutboundRemasker(contexts);

  if (remasker.entries.length === 0) return request;

  const remaskCall = (functionCall: unknown): unknown => {
    if (
      typeof functionCall !== "object" ||
      functionCall === null ||
      !("arguments" in functionCall) ||
      typeof functionCall.arguments !== "string"
    ) {
      return functionCall;
    }
    const remasked = remaskSerializedJsonValues(functionCall.arguments, remasker);
    return remasked === functionCall.arguments
      ? functionCall
      : { ...functionCall, arguments: remasked };
  };

  let requestChanged = false;
  const messages = request.messages.map((message) => {
    if (message.role !== "assistant") return message;

    let messageChanged = false;
    const toolCalls = Array.isArray(message.tool_calls)
      ? message.tool_calls.map((toolCall) => {
          if (typeof toolCall !== "object" || toolCall === null || !("function" in toolCall)) {
            return toolCall;
          }
          const remasked = remaskCall(toolCall.function);
          if (remasked === toolCall.function) return toolCall;
          messageChanged = true;
          return { ...toolCall, function: remasked };
        })
      : undefined;
    const functionCall = remaskCall(message.function_call);
    if (functionCall !== message.function_call) messageChanged = true;

    if (!messageChanged) return message;
    requestChanged = true;
    return {
      ...message,
      ...(toolCalls ? { tool_calls: toolCalls } : {}),
      ...(functionCall ? { function_call: functionCall } : {}),
    };
  });

  return requestChanged ? { ...request, messages } : request;
}

/** Appends to a leading system or developer message, or adds a system message when there is none. */
export function appendOpenAISystemText(request: OpenAIRequest, text: string): OpenAIRequest {
  const [first, ...rest] = request.messages;
  if (!first || (first.role !== "system" && first.role !== "developer")) {
    return { ...request, messages: [{ role: "system", content: text }, ...request.messages] };
  }

  const content = Array.isArray(first.content)
    ? [...first.content, { type: "text", text }]
    : [first.content, text].filter(Boolean).join("\n\n");
  return { ...request, messages: [{ ...first, content }, ...rest] };
}

/**
 * OpenAI request extractor
 *
 * Handles both string content and multimodal array content.
 * System prompts are just messages with role "system".
 */
export const openaiExtractor: RequestExtractor<OpenAIRequest, OpenAIResponse> = {
  extractTexts(request: OpenAIRequest): TextSpan[] {
    const spans: TextSpan[] = [];

    for (let msgIdx = 0; msgIdx < request.messages.length; msgIdx++) {
      const msg = request.messages[msgIdx];

      if (typeof msg.content === "string") {
        spans.push({
          text: msg.content,
          path: `messages[${msgIdx}].content`,
          messageIndex: msgIdx,
          partIndex: 0,
          role: msg.role,
        });
      } else if (Array.isArray(msg.content)) {
        for (let partIdx = 0; partIdx < msg.content.length; partIdx++) {
          const part = msg.content[partIdx] as OpenAIContentPart;
          if (part.type === "text" && typeof part.text === "string") {
            spans.push({
              text: part.text,
              path: `messages[${msgIdx}].content[${partIdx}].text`,
              messageIndex: msgIdx,
              partIndex: partIdx,
              role: msg.role,
            });
          }
        }
      }

      if (typeof msg.reasoning_content === "string" && msg.reasoning_content.length > 0) {
        spans.push({
          text: msg.reasoning_content,
          path: `messages[${msgIdx}].reasoning_content`,
          messageIndex: msgIdx,
          partIndex: -1,
          role: msg.role,
        });
      }

      // Scan replayed tool-call and legacy function_call arguments under the tool role
      // so PII/secrets appearing first or only in tool calls do not reach the provider.
      const pushArgumentSpans = (
        argumentsText: string,
        basePath: string,
        partIndex: number,
        nestedPartIndex?: number,
      ) => {
        const leaves = argumentLeaves(argumentsText);
        if (!leaves) {
          spans.push({
            text: decodeSafeUnicodeEscapes(argumentsText),
            path: basePath,
            messageIndex: msgIdx,
            partIndex,
            nestedPartIndex,
            role: "tool",
            isToolInput: true,
            isSerializedJson: true,
          });
          return;
        }
        leaves.forEach((leaf, leafIdx) => {
          spans.push({
            text: leaf.text,
            path: `${basePath}#${leafIdx}`,
            messageIndex: msgIdx,
            partIndex,
            nestedPartIndex,
            role: "tool",
            isToolInput: true,
          });
        });
      };

      const toolCalls = (msg as { tool_calls?: unknown }).tool_calls;
      if (Array.isArray(toolCalls)) {
        toolCalls.forEach((toolCall, toolIdx) => {
          const fn = (toolCall as { function?: { arguments?: unknown } })?.function;
          if (typeof fn?.arguments === "string" && fn.arguments) {
            pushArgumentSpans(
              fn.arguments,
              `messages[${msgIdx}].tool_calls[${toolIdx}].function.arguments`,
              -2,
              toolIdx,
            );
          }
        });
      }

      const legacy = (msg as { function_call?: { arguments?: unknown } }).function_call;
      if (typeof legacy?.arguments === "string" && legacy.arguments) {
        pushArgumentSpans(legacy.arguments, `messages[${msgIdx}].function_call.arguments`, -3);
      }
    }

    return spans;
  },

  applyMasked(request: OpenAIRequest, maskedSpans: MaskedSpan[]): OpenAIRequest {
    const byPath = new Map<string, string>();
    const byIndex = new Map<string, string>();
    for (const span of maskedSpans) {
      if (span.path) {
        byPath.set(span.path, span.maskedText);
      }
      byIndex.set(
        `${span.messageIndex}:${span.partIndex}:${span.nestedPartIndex ?? ""}`,
        span.maskedText,
      );
    }

    const maskedMessages = request.messages.map((msg, msgIdx) => {
      let nextMsg = msg;

      if (typeof msg.content === "string") {
        const masked = byPath.get(`messages[${msgIdx}].content`) ?? byIndex.get(`${msgIdx}:0:`);
        if (masked !== undefined) {
          nextMsg = { ...nextMsg, content: masked };
        }
      } else if (Array.isArray(msg.content)) {
        const transformedContent = msg.content.map((part: OpenAIContentPart, partIdx: number) => {
          const masked =
            byPath.get(`messages[${msgIdx}].content[${partIdx}].text`) ??
            byIndex.get(`${msgIdx}:${partIdx}:`);
          if (part.type === "text" && masked !== undefined) {
            return { ...part, text: masked };
          }
          return part;
        });
        nextMsg = { ...nextMsg, content: transformedContent };
      }

      if (typeof msg.reasoning_content === "string") {
        const maskedReasoning =
          byPath.get(`messages[${msgIdx}].reasoning_content`) ?? byIndex.get(`${msgIdx}:-1:`);
        if (maskedReasoning !== undefined) {
          nextMsg = { ...nextMsg, reasoning_content: maskedReasoning };
        }
      }

      const toolCalls = (msg as { tool_calls?: unknown }).tool_calls;
      if (Array.isArray(toolCalls)) {
        let toolCallsChanged = false;
        const maskedToolCalls = toolCalls.map((toolCall, toolIdx) => {
          const fn = (toolCall as { function?: Record<string, unknown> })?.function;
          if (!fn || typeof fn.arguments !== "string") return toolCall;
          const masked = maskedArguments(
            fn.arguments,
            `messages[${msgIdx}].tool_calls[${toolIdx}].function.arguments`,
            byPath,
          );
          if (masked === undefined) return toolCall;
          toolCallsChanged = true;
          return { ...toolCall, function: { ...fn, arguments: masked } };
        });
        if (toolCallsChanged) {
          nextMsg = { ...nextMsg, tool_calls: maskedToolCalls };
        }
      }

      const legacy = (msg as { function_call?: Record<string, unknown> }).function_call;
      if (legacy && typeof legacy.arguments === "string") {
        const legacyMasked = maskedArguments(
          legacy.arguments,
          `messages[${msgIdx}].function_call.arguments`,
          byPath,
        );
        if (legacyMasked !== undefined) {
          nextMsg = {
            ...nextMsg,
            function_call: { ...legacy, arguments: legacyMasked },
          };
        }
      }

      return nextMsg;
    });

    return { ...request, messages: maskedMessages };
  },

  unmaskResponse(
    response: OpenAIResponse,
    context: PlaceholderContext,
    formatValue?: (original: string) => string,
  ): OpenAIResponse {
    return {
      ...response,
      choices: response.choices.map((choice) => {
        const toolCalls = choice.message.tool_calls;
        const reasoningContent = choice.message.reasoning_content;

        return {
          ...choice,
          message: {
            ...choice.message,
            content: unmaskContent(choice.message.content, context, formatValue),
            ...(typeof reasoningContent === "string"
              ? { reasoning_content: restorePlaceholders(reasoningContent, context, formatValue) }
              : {}),
            ...(Array.isArray(toolCalls)
              ? { tool_calls: unmaskToolCalls(toolCalls, context, formatValue) }
              : {}),
            ...(choice.message.function_call
              ? {
                  function_call: unmaskFunctionCall(
                    choice.message.function_call,
                    context,
                    formatValue,
                  ),
                }
              : {}),
          },
        };
      }),
    };
  },
};
