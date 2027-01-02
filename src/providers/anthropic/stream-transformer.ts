// Anthropic SSE differs from OpenAI: event lines identify message/content events,
// and content arrives as text or partial serialized tool-input JSON deltas.

import type { MaskingConfig } from "../../config";
import type { PlaceholderContext } from "../../masking/context";
import { createRestoreFormatter } from "../../masking/restore-policy";
import { StreamRestorer } from "../../masking/stream-restorer";
import {
  formatRawSSEFrame,
  replaceSSEFrameData,
  type SSEFrame,
  SSEFrameParser,
} from "../../protocols/sse/frame-parser";

interface ParsedEvent {
  type?: unknown;
  index?: unknown;
  delta?: {
    type?: unknown;
    text?: unknown;
    partial_json?: unknown;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

interface PendingFrame {
  output: string | undefined;
}

interface PendingToolFrame extends PendingFrame {
  frame: SSEFrame;
  data: string;
  event: ParsedEvent;
  fragmentLength: number;
}

interface ToolBlockState {
  json: string;
  frames: PendingToolFrame[];
}

function replacePartialJsonValue(
  data: string,
  originalFragment: string,
  restoredFragment: string,
): string | undefined {
  const originalValue = JSON.stringify(originalFragment);
  const restoredValue = JSON.stringify(restoredFragment);
  const property = /"partial_json"\s*:\s*/g;
  let match = property.exec(data);

  while (match) {
    const valueStart = match.index + match[0].length;
    if (data.startsWith(originalValue, valueStart)) {
      return (
        data.slice(0, valueStart) + restoredValue + data.slice(valueStart + originalValue.length)
      );
    }
    match = property.exec(data);
  }

  return undefined;
}

function distributeJson(json: string, frames: PendingToolFrame[]): string[] {
  let offset = 0;

  return frames.map((frame, index) => {
    if (index === frames.length - 1) {
      return json.slice(offset);
    }

    const fragment = json.slice(offset, offset + frame.fragmentLength);
    offset += frame.fragmentLength;
    return fragment;
  });
}

interface StringReplacement {
  start: number;
  end: number;
  value: string;
}

interface SerializedCharacter {
  start: number;
  end: number;
  value: string;
}

function decodeSerializedString(value: string): SerializedCharacter[] {
  const characters: SerializedCharacter[] = [];
  let position = 0;

  while (position < value.length) {
    if (value[position] !== "\\") {
      characters.push({ start: position, end: position + 1, value: value[position] });
      position++;
      continue;
    }

    const escapeCode = value[position + 1];
    if (escapeCode === "u") {
      characters.push({
        start: position,
        end: position + 6,
        value: String.fromCharCode(Number.parseInt(value.slice(position + 2, position + 6), 16)),
      });
      position += 6;
      continue;
    }

    const escapedValues: Record<string, string> = {
      '"': '"',
      "\\": "\\",
      "/": "/",
      b: "\b",
      f: "\f",
      n: "\n",
      r: "\r",
      t: "\t",
    };
    characters.push({ start: position, end: position + 2, value: escapedValues[escapeCode] });
    position += 2;
  }

  return characters;
}

function restoreSerializedStringForContext(
  value: string,
  context: PlaceholderContext | undefined,
  formatValue: ((original: string) => string) | undefined,
): string {
  if (!context) return value;
  const entries = Object.entries(context.mapping).filter(([placeholder]) => Boolean(placeholder));
  if (entries.length === 0) return value;

  // Decode once per context and perform single-pass non-overlapping replacement
  // (longest key wins) so restored values are never re-substituted within the same pass.
  const characters = decodeSerializedString(value);
  const decoded = characters.map((character) => character.value).join("");
  if (!decoded.includes("[") && entries.every(([key]) => key.includes("["))) {
    return value;
  }

  const ordered = entries.sort(([left], [right]) => right.length - left.length);
  const candidates: Array<{ start: number; end: number; placeholder: string; original: string }> =
    [];

  for (const [placeholder, original] of ordered) {
    let matchStart = decoded.indexOf(placeholder);
    while (matchStart !== -1) {
      candidates.push({
        start: matchStart,
        end: matchStart + placeholder.length,
        placeholder,
        original,
      });
      matchStart = decoded.indexOf(placeholder, matchStart + placeholder.length);
    }
  }

  if (candidates.length === 0) return value;

  candidates.sort((a, b) => b.placeholder.length - a.placeholder.length || a.start - b.start);
  const selected: typeof candidates = [];
  for (const candidate of candidates) {
    if (selected.some((match) => candidate.start < match.end && match.start < candidate.end)) {
      continue;
    }
    selected.push(candidate);
  }
  selected.sort((a, b) => a.start - b.start);

  let result = "";
  let unchangedStart = 0;
  for (const match of selected) {
    const rawStart = characters[match.start].start;
    const rawEnd = characters[match.end - 1].end;
    const serialized = JSON.stringify(
      formatValue ? formatValue(match.original) : match.original,
    ).slice(1, -1);
    result += value.slice(unchangedStart, rawStart) + serialized;
    unchangedStart = rawEnd;
  }

  return result + value.slice(unchangedStart);
}

function restoreSerializedString(
  value: string,
  contexts: Array<PlaceholderContext | undefined>,
  formatValue: ((original: string) => string) | undefined,
): string {
  let result = value;
  for (const context of contexts) {
    result = restoreSerializedStringForContext(result, context, formatValue);
  }
  return result;
}

function restoreJsonStringValues(
  json: string,
  contexts: Array<PlaceholderContext | undefined>,
  formatValue: ((original: string) => string) | undefined,
): string | undefined {
  let position = 0;
  const replacements: StringReplacement[] = [];

  function skipWhitespace() {
    while (
      json[position] === " " ||
      json[position] === "\t" ||
      json[position] === "\n" ||
      json[position] === "\r"
    ) {
      position++;
    }
  }

  function parseString(restoreValue: boolean) {
    if (json[position] !== '"') throw new Error("Expected JSON string");
    position++;
    const contentStart = position;

    while (position < json.length) {
      const character = json[position];

      if (character === '"') {
        if (restoreValue) {
          const original = json.slice(contentStart, position);
          const restored = restoreSerializedString(original, contexts, formatValue);
          if (restored !== original) {
            replacements.push({ start: contentStart, end: position, value: restored });
          }
        }
        position++;
        return;
      }

      if (character === "\\") {
        const escapeCode = json[position + 1];
        if (escapeCode === "u") {
          if (!/^[0-9a-fA-F]{4}$/.test(json.slice(position + 2, position + 6))) {
            throw new Error("Invalid JSON Unicode escape");
          }
          position += 6;
          continue;
        }
        if (!escapeCode || !'"\\/bfnrt'.includes(escapeCode)) {
          throw new Error("Invalid JSON escape");
        }
        position += 2;
        continue;
      }

      if (character.charCodeAt(0) < 0x20) throw new Error("Invalid JSON control character");
      position++;
    }

    throw new Error("Incomplete JSON string");
  }

  function parseArray() {
    position++;
    skipWhitespace();
    if (json[position] === "]") {
      position++;
      return;
    }

    while (true) {
      parseValue();
      skipWhitespace();
      if (json[position] === "]") {
        position++;
        return;
      }
      if (json[position] !== ",") throw new Error("Invalid JSON array");
      position++;
      skipWhitespace();
    }
  }

  function parseObject() {
    position++;
    skipWhitespace();
    if (json[position] === "}") {
      position++;
      return;
    }

    while (true) {
      parseString(false);
      skipWhitespace();
      if (json[position] !== ":") throw new Error("Invalid JSON object");
      position++;
      parseValue();
      skipWhitespace();
      if (json[position] === "}") {
        position++;
        return;
      }
      if (json[position] !== ",") throw new Error("Invalid JSON object");
      position++;
      skipWhitespace();
    }
  }

  function parseValue() {
    skipWhitespace();
    const character = json[position];

    if (character === '"') {
      parseString(true);
      return;
    }
    if (character === "{") {
      parseObject();
      return;
    }
    if (character === "[") {
      parseArray();
      return;
    }

    for (const literal of ["true", "false", "null"]) {
      if (json.startsWith(literal, position)) {
        position += literal.length;
        return;
      }
    }

    const number = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(json.slice(position))?.[0];
    if (!number) throw new Error("Invalid JSON value");
    position += number.length;
  }

  try {
    parseValue();
    skipWhitespace();
    if (position !== json.length) return undefined;
  } catch {
    return undefined;
  }

  if (replacements.length === 0) return undefined;

  let restored = "";
  let unchangedStart = 0;
  for (const replacement of replacements) {
    restored += json.slice(unchangedStart, replacement.start) + replacement.value;
    unchangedStart = replacement.end;
  }
  return restored + json.slice(unchangedStart);
}

export function createAnthropicUnmaskingStream(
  source: ReadableStream<Uint8Array>,
  piiContext: PlaceholderContext | undefined,
  config: MaskingConfig,
  secretsContext?: PlaceholderContext,
): ReadableStream<Uint8Array> {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  const textRestorers = new Map<number, StreamRestorer>();
  const formatValue = createRestoreFormatter(config);
  const toolBlocks = new Map<number, ToolBlockState>();
  const pendingFrames: PendingFrame[] = [];
  let lastPendingFrame: PendingFrame | undefined;
  let lastFrameDropped = false;
  let lastEmittedOutput = "";

  function getTextRestorer(index: number): StreamRestorer {
    let restorer = textRestorers.get(index);
    if (!restorer) {
      restorer = new StreamRestorer({ piiContext, secretsContext, config });
      textRestorers.set(index, restorer);
    }
    return restorer;
  }

  function flushTextBlock(index: number): string {
    const restorer = textRestorers.get(index);
    if (!restorer) return "";
    textRestorers.delete(index);
    return restorer.flush();
  }

  return new ReadableStream({
    async start(controller) {
      const reader = source.getReader();
      const parser = new SSEFrameParser({
        onSeparatorLF: () => {
          if (lastFrameDropped) return;
          if (lastPendingFrame && pendingFrames.includes(lastPendingFrame)) {
            if (
              typeof lastPendingFrame.output === "string" &&
              lastPendingFrame.output.endsWith("\r")
            ) {
              lastPendingFrame.output += "\n";
            }
            return;
          }
          if (lastEmittedOutput.endsWith("\r")) {
            lastEmittedOutput += "\n";
            controller.enqueue(encoder.encode("\n"));
          }
        },
      });

      function pushPendingFrame(frame: PendingFrame, dropped = false) {
        lastPendingFrame = frame;
        lastFrameDropped = dropped;
        pendingFrames.push(frame);
      }

      function flushReadyFrames() {
        while (pendingFrames[0]?.output !== undefined) {
          const pending = pendingFrames.shift();
          if (pending?.output) {
            lastEmittedOutput = pending.output;
            controller.enqueue(encoder.encode(pending.output));
          }
        }
      }

      function restoreChangedToolJson(json: string): string | undefined {
        return restoreJsonStringValues(json, [piiContext, secretsContext], formatValue);
      }

      function finalizeToolBlock(index: number) {
        const state = toolBlocks.get(index);
        if (!state) return;

        const restoredJson = restoreChangedToolJson(state.json);
        if (restoredJson === undefined) {
          for (const pending of state.frames) {
            pending.output = formatRawSSEFrame(pending.frame);
          }
        } else {
          const fragments = distributeJson(restoredJson, state.frames);
          const restoredData = state.frames.map((pending, frameIndex) =>
            replacePartialJsonValue(
              pending.data,
              pending.event.delta?.partial_json as string,
              fragments[frameIndex],
            ),
          );

          if (restoredData.some((data) => data === undefined)) {
            for (const pending of state.frames) {
              pending.output = formatRawSSEFrame(pending.frame);
            }
            toolBlocks.delete(index);
            return;
          }

          for (let frameIndex = 0; frameIndex < state.frames.length; frameIndex++) {
            const pending = state.frames[frameIndex];
            pending.output = replaceSSEFrameData(pending.frame, restoredData[frameIndex] as string);
          }
        }

        toolBlocks.delete(index);
      }

      function processFrame(frame: SSEFrame) {
        if (frame.data === undefined) {
          pushPendingFrame({ output: formatRawSSEFrame(frame) });
          flushReadyFrames();
          return;
        }

        let parsed: ParsedEvent;
        try {
          parsed = JSON.parse(frame.data) as ParsedEvent;
        } catch {
          pushPendingFrame({ output: formatRawSSEFrame(frame) });
          flushReadyFrames();
          return;
        }

        if (
          parsed.type === "content_block_delta" &&
          typeof parsed.index === "number" &&
          parsed.delta?.type === "input_json_delta" &&
          typeof parsed.delta.partial_json === "string"
        ) {
          const pending: PendingToolFrame = {
            output: undefined,
            frame,
            data: frame.data,
            event: parsed,
            fragmentLength: parsed.delta.partial_json.length,
          };
          const state = toolBlocks.get(parsed.index) ?? { json: "", frames: [] };
          state.json += parsed.delta.partial_json;
          state.frames.push(pending);
          toolBlocks.set(parsed.index, state);
          pushPendingFrame(pending);
          flushReadyFrames();
          return;
        }

        if (parsed.type === "content_block_stop" && typeof parsed.index === "number") {
          finalizeToolBlock(parsed.index);
          const flushedText = flushTextBlock(parsed.index);
          if (flushedText) {
            const flushEvent = {
              type: "content_block_delta",
              index: parsed.index,
              delta: { type: "text_delta", text: flushedText },
            };
            pushPendingFrame({
              output: `event: content_block_delta\ndata: ${JSON.stringify(flushEvent)}\n\n`,
            });
          }
        }

        if (parsed.type === "message_delta" || parsed.type === "message_stop") {
          // If upstream omitted content_block_stop for a text block, emit its
          // buffered tail before end-of-message frames so clients do not lose it.
          for (const index of [...textRestorers.keys()]) {
            const flushedText = flushTextBlock(index);
            if (flushedText) {
              const flushEvent = {
                type: "content_block_delta",
                index,
                delta: { type: "text_delta", text: flushedText },
              };
              pushPendingFrame({
                output: `event: content_block_delta\ndata: ${JSON.stringify(flushEvent)}\n\n`,
              });
            }
          }
        }

        if (
          parsed.type === "content_block_delta" &&
          parsed.delta?.type === "text_delta" &&
          typeof parsed.delta.text === "string"
        ) {
          const blockIndex = typeof parsed.index === "number" ? parsed.index : 0;
          const processedText = getTextRestorer(blockIndex).restoreChunk(parsed.delta.text);

          if (processedText === parsed.delta.text) {
            pushPendingFrame({ output: formatRawSSEFrame(frame) });
          } else if (processedText) {
            pushPendingFrame({
              output: replaceSSEFrameData(
                frame,
                JSON.stringify({
                  ...parsed,
                  delta: { ...parsed.delta, text: processedText },
                }),
              ),
            });
          } else {
            // Text is buffered for a possible partial placeholder: drop the whole frame.
            // An event line without data is not valid for SSE clients.
            pushPendingFrame({ output: "" }, true);
          }
        } else {
          pushPendingFrame({ output: formatRawSSEFrame(frame) });
        }

        flushReadyFrames();
      }

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          const chunk = decoder.decode(value, { stream: true });
          if (chunk) {
            parser.push(chunk, processFrame);
          }
        }

        const tail = decoder.decode();
        let danglingHeaderFrame: SSEFrame | undefined;
        const handleEofFrame = (frame: SSEFrame) => {
          if (!frame.terminatedByBlankLine && frame.data === undefined && frame.lines.length > 0) {
            danglingHeaderFrame = frame;
            return;
          }
          processFrame(frame);
        };

        if (tail) {
          parser.push(tail, handleEofFrame);
        }
        parser.finish(handleEofFrame);

        for (const index of [...toolBlocks.keys()]) {
          finalizeToolBlock(index);
        }
        flushReadyFrames();

        for (const index of [...textRestorers.keys()]) {
          const flushed = flushTextBlock(index);
          if (flushed) {
            const finalEvent = {
              type: "content_block_delta",
              index,
              delta: { type: "text_delta", text: flushed },
            };
            const hasBlankLine =
              !lastEmittedOutput ||
              lastEmittedOutput.endsWith("\r\n\r\n") ||
              lastEmittedOutput.endsWith("\n\n") ||
              lastEmittedOutput.endsWith("\r\r") ||
              lastEmittedOutput.endsWith("\r\n\n") ||
              lastEmittedOutput.endsWith("\n\r\n") ||
              lastEmittedOutput.endsWith("\r\n\r") ||
              lastEmittedOutput.endsWith("\n\r");
            const boundaryPrefix = hasBlankLine
              ? ""
              : lastEmittedOutput.endsWith("\n")
                ? "\n"
                : "\n\n";
            const serialized = `${boundaryPrefix}event: content_block_delta\ndata: ${JSON.stringify(finalEvent)}\n\n`;
            lastEmittedOutput = serialized;
            controller.enqueue(encoder.encode(serialized));
          }
        }

        if (danglingHeaderFrame) {
          controller.enqueue(encoder.encode(formatRawSSEFrame(danglingHeaderFrame)));
        }

        controller.close();
      } catch (error) {
        controller.error(error);
      } finally {
        reader.releaseLock();
      }
    },
  });
}
