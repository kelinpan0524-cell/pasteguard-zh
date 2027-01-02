import type { MaskingConfig } from "../../config";
import { type PlaceholderContext, restorePlaceholders } from "../../masking/context";
import {
  isResponsesFunctionCallArguments,
  type ResponsesResponse,
  responsesExtractor,
  restoreSerializedFunctionCallArguments,
} from "../../masking/extractors/responses";
import { createRestoreFormatter } from "../../masking/restore-policy";
import { StreamRestorer } from "../../masking/stream-restorer";
import { type SSEFrame, SSEFrameParser } from "../sse/frame-parser";

interface ArgumentStreamState {
  restorer: StreamRestorer;
  pendingFrames: EventTimelineFrame[];
}

interface TextStreamState {
  deltaType: string;
  itemId?: string;
  outputIndex?: number;
  contentIndex?: number;
  summaryIndex?: number;
  sawEventHeader: boolean;
  restorer: StreamRestorer;
}

interface EventTimelineFrame {
  event: Record<string, unknown>;
  ready: boolean;
}

type TimelineFrame = EventTimelineFrame | { line: string; ready: boolean };

const DONE_TO_DELTA_TYPE: Readonly<Record<string, string>> = {
  "response.output_text.done": "response.output_text.delta",
  "response.refusal.done": "response.refusal.delta",
  "response.reasoning_summary_text.done": "response.reasoning_summary_text.delta",
  "response.reasoning_text.done": "response.reasoning_text.delta",
};

const STREAMING_TEXT_DELTA_TYPES = new Set(Object.values(DONE_TO_DELTA_TYPE));

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function createResponsesUnmaskingStream(
  stream: ReadableStream<Uint8Array>,
  piiContext: PlaceholderContext | undefined,
  maskingConfig: MaskingConfig,
  secretsContext?: PlaceholderContext,
): ReadableStream<Uint8Array> {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let streamTerminated = false;
  let needsBlankLineBeforeTextFlush = false;
  const parser = new SSEFrameParser({ earlyDoneSentinel: true });
  const textStreams = new Map<string, TextStreamState>();
  const pendingArguments = new Map<string, ArgumentStreamState>();
  const timeline: TimelineFrame[] = [];
  const restoreFormatter = createRestoreFormatter(maskingConfig);
  const jsonStringFormatter = (original: string) => {
    const restored = restoreFormatter ? restoreFormatter(original) : original;
    return JSON.stringify(restored).slice(1, -1);
  };

  function argumentKey(payload: Record<string, unknown>): string | undefined {
    return typeof payload.item_id === "string" && typeof payload.output_index === "number"
      ? JSON.stringify([payload.item_id, payload.output_index])
      : undefined;
  }

  function createTextRestorer(): StreamRestorer {
    return new StreamRestorer({
      piiContext,
      secretsContext,
      config: maskingConfig,
    });
  }

  function createArgumentRestorer(): StreamRestorer {
    return new StreamRestorer({
      piiContext,
      secretsContext,
      config: maskingConfig,
      formatValue: jsonStringFormatter,
    });
  }

  function textStreamKey(deltaType: string, payload: Record<string, unknown>): string {
    return JSON.stringify([
      deltaType,
      typeof payload.item_id === "string" ? payload.item_id : null,
      typeof payload.output_index === "number" ? payload.output_index : null,
      typeof payload.content_index === "number" ? payload.content_index : null,
      typeof payload.summary_index === "number" ? payload.summary_index : null,
    ]);
  }

  function getTextStream(
    deltaType: string,
    payload: Record<string, unknown>,
    sawEventHeader: boolean,
  ): TextStreamState {
    const key = textStreamKey(deltaType, payload);
    let state = textStreams.get(key);
    if (!state) {
      state = {
        deltaType,
        itemId: typeof payload.item_id === "string" ? payload.item_id : undefined,
        outputIndex: typeof payload.output_index === "number" ? payload.output_index : undefined,
        contentIndex: typeof payload.content_index === "number" ? payload.content_index : undefined,
        summaryIndex: typeof payload.summary_index === "number" ? payload.summary_index : undefined,
        sawEventHeader,
        restorer: createTextRestorer(),
      };
      textStreams.set(key, state);
    } else if (sawEventHeader) {
      state.sawEventHeader = true;
    }
    return state;
  }

  function restoreCompleteText(text: string): string {
    let result = text;
    if (piiContext) {
      result = restorePlaceholders(result, piiContext, restoreFormatter);
    }
    if (secretsContext) {
      result = restorePlaceholders(result, secretsContext, restoreFormatter);
    }
    return result;
  }

  function restoreCompleteArguments(text: string): string {
    let result = text;
    if (piiContext) {
      result = restoreSerializedFunctionCallArguments(result, piiContext, restoreFormatter);
    }
    if (secretsContext) {
      result = restoreSerializedFunctionCallArguments(result, secretsContext, restoreFormatter);
    }
    return result;
  }

  function releaseArgument(key: string | undefined): void {
    if (!key) return;

    const state = pendingArguments.get(key);
    if (!state) return;

    pendingArguments.delete(key);
    const delta = state.restorer.flush();
    const lastFrame = state.pendingFrames.at(-1);
    if (delta && lastFrame) {
      lastFrame.event.delta = `${String(lastFrame.event.delta)}${delta}`;
    }
    for (const frame of state.pendingFrames) frame.ready = true;
  }

  function releaseAllArgumentFrames(): void {
    for (const key of pendingArguments.keys()) releaseArgument(key);
  }

  function flushTextStreamKey(key: string, includeChannelIdentity: boolean): void {
    const state = textStreams.get(key);
    if (!state) return;
    textStreams.delete(key);
    const delta = state.restorer.flush();
    if (!delta) return;

    if (needsBlankLineBeforeTextFlush) {
      enqueueLine("");
      needsBlankLineBeforeTextFlush = false;
    }

    if (state.sawEventHeader) {
      enqueueLine(`event: ${state.deltaType}`);
    }
    const flushEvent: Record<string, unknown> = { type: state.deltaType, delta };
    if (includeChannelIdentity) {
      if (state.itemId !== undefined) flushEvent.item_id = state.itemId;
      if (state.outputIndex !== undefined) flushEvent.output_index = state.outputIndex;
      if (state.contentIndex !== undefined) flushEvent.content_index = state.contentIndex;
      if (state.summaryIndex !== undefined) flushEvent.summary_index = state.summaryIndex;
    }
    enqueueEvent(flushEvent);
    enqueueLine("");
  }

  function enqueueTextFlush(includeChannelIdentity = false): void {
    for (const key of [...textStreams.keys()]) {
      flushTextStreamKey(key, includeChannelIdentity);
    }
  }

  function isCompatibleTextStream(
    state: TextStreamState,
    itemId: string | undefined,
    outputIndex: number | undefined,
    contentIndex: number | undefined,
    summaryIndex: number | undefined,
  ): boolean {
    return (
      (itemId === undefined || state.itemId === undefined || state.itemId === itemId) &&
      (outputIndex === undefined ||
        state.outputIndex === undefined ||
        state.outputIndex === outputIndex) &&
      (contentIndex === undefined ||
        state.contentIndex === undefined ||
        state.contentIndex === contentIndex) &&
      (summaryIndex === undefined ||
        state.summaryIndex === undefined ||
        state.summaryIndex === summaryIndex)
    );
  }

  function flushTextStreamsBefore(payload: Record<string, unknown>): void {
    const type = typeof payload.type === "string" ? payload.type : undefined;
    if (!type) return;

    if (
      type === "response.completed" ||
      type === "response.incomplete" ||
      type === "response.failed"
    ) {
      enqueueTextFlush(true);
      return;
    }

    const deltaType = DONE_TO_DELTA_TYPE[type];
    if (deltaType) {
      const exactKey = textStreamKey(deltaType, payload);
      if (textStreams.has(exactKey)) {
        flushTextStreamKey(exactKey, true);
        return;
      }
      const itemId = typeof payload.item_id === "string" ? payload.item_id : undefined;
      const outputIndex =
        typeof payload.output_index === "number" ? payload.output_index : undefined;
      const contentIndex =
        typeof payload.content_index === "number" ? payload.content_index : undefined;
      const summaryIndex =
        typeof payload.summary_index === "number" ? payload.summary_index : undefined;
      for (const [key, state] of [...textStreams.entries()]) {
        if (
          state.deltaType === deltaType &&
          isCompatibleTextStream(state, itemId, outputIndex, contentIndex, summaryIndex)
        ) {
          flushTextStreamKey(key, true);
        }
      }
      return;
    }

    if (type === "response.content_part.done") {
      const itemId = typeof payload.item_id === "string" ? payload.item_id : undefined;
      const outputIndex =
        typeof payload.output_index === "number" ? payload.output_index : undefined;
      const contentIndex =
        typeof payload.content_index === "number" ? payload.content_index : undefined;
      for (const [key, state] of [...textStreams.entries()]) {
        if (isCompatibleTextStream(state, itemId, outputIndex, contentIndex, undefined)) {
          flushTextStreamKey(key, true);
        }
      }
      return;
    }

    if (type === "response.output_item.done") {
      const itemId =
        isRecord(payload.item) && typeof payload.item.id === "string" ? payload.item.id : undefined;
      const outputIndex =
        typeof payload.output_index === "number" ? payload.output_index : undefined;
      for (const [key, state] of [...textStreams.entries()]) {
        if (isCompatibleTextStream(state, itemId, outputIndex, undefined, undefined)) {
          flushTextStreamKey(key, true);
        }
      }
    }
  }

  function releaseArgumentsBefore(payload: Record<string, unknown>): void {
    if (
      payload.type === "response.completed" ||
      payload.type === "response.incomplete" ||
      payload.type === "response.failed"
    ) {
      releaseAllArgumentFrames();
    } else if (payload.type === "response.function_call_arguments.done") {
      releaseArgument(argumentKey(payload));
    } else if (
      payload.type === "response.output_item.done" &&
      isRecord(payload.item) &&
      payload.item.type === "function_call"
    ) {
      releaseArgument(
        argumentKey({ item_id: payload.item.id, output_index: payload.output_index }),
      );
    }
  }

  function enqueueEvent(event: Record<string, unknown>, ready = true): EventTimelineFrame {
    const frame = { event, ready };
    timeline.push(frame);
    return frame;
  }

  function enqueueLine(line: string): void {
    timeline.push({ line, ready: true });
  }

  function drainTimeline(): string {
    let output = "";
    while (timeline[0]?.ready) {
      const frame = timeline.shift()!;
      output += `${"event" in frame ? `data: ${JSON.stringify(frame.event)}` : frame.line}\n`;
    }
    return output;
  }

  function enqueueArgumentDelta(payload: Record<string, unknown>): void {
    const key = argumentKey(payload);
    if (!key || typeof payload.delta !== "string") {
      enqueueEvent(payload);
      return;
    }

    const state = pendingArguments.get(key) ?? {
      restorer: createArgumentRestorer(),
      pendingFrames: [],
    };
    const delta = state.restorer.restoreChunk(payload.delta);
    const hasPending = state.restorer.hasPending();
    const frame = enqueueEvent({ ...payload, delta }, !hasPending);

    if (hasPending) {
      state.pendingFrames.push(frame);
      pendingArguments.set(key, state);
    } else {
      for (const pendingFrame of state.pendingFrames) pendingFrame.ready = true;
      pendingArguments.delete(key);
    }
  }

  function unmaskPayload(
    payload: Record<string, unknown>,
    sawEventHeader: boolean,
  ): Record<string, unknown> {
    releaseArgumentsBefore(payload);
    flushTextStreamsBefore(payload);

    const type = typeof payload.type === "string" ? payload.type : undefined;
    if (type && STREAMING_TEXT_DELTA_TYPES.has(type) && typeof payload.delta === "string") {
      const state = getTextStream(type, payload, sawEventHeader);
      return {
        ...payload,
        delta: state.restorer.restoreChunk(payload.delta),
      };
    }

    const result = payload as ResponsesResponse;
    const spans = responsesExtractor.extractTexts(result);

    if (spans.length === 0) {
      return result;
    }

    return responsesExtractor.applyMasked(
      result,
      spans.map((span) => ({
        ...span,
        maskedText: isResponsesFunctionCallArguments(result, span.path)
          ? restoreCompleteArguments(span.text)
          : restoreCompleteText(span.text),
      })),
    );
  }

  function dispatchFrame(frame: SSEFrame): void {
    // Keep the original lines for malformed frames. Emit headers only after any
    // synthetic text flush, so it cannot steal the following event's type.
    if (frame.data === undefined) {
      for (const line of frame.lines) enqueueLine(line);
      return;
    }

    function flushFrameHeaders(): void {
      for (const line of frame.headers) enqueueLine(line);
    }

    if (frame.isDoneSentinel || frame.data === "[DONE]") {
      streamTerminated = true;
      releaseAllArgumentFrames();
      enqueueTextFlush();
      if (needsBlankLineBeforeTextFlush) {
        enqueueLine("");
        needsBlankLineBeforeTextFlush = false;
      }
      flushFrameHeaders();
      enqueueLine("data: [DONE]");
      enqueueLine("");
      return;
    }

    try {
      const payload = JSON.parse(frame.data) as unknown;
      const sawEventHeader = frame.headers.some((header) => header.startsWith("event:"));
      if (!isRecord(payload)) {
        flushFrameHeaders();
        enqueueEvent(payload as Record<string, unknown>);
      } else if (payload.type === "response.function_call_arguments.delta") {
        flushFrameHeaders();
        enqueueArgumentDelta(payload);
      } else {
        const unmasked = unmaskPayload(payload, sawEventHeader);
        flushFrameHeaders();
        enqueueEvent(unmasked);
      }
    } catch {
      for (const line of frame.lines) enqueueLine(line);
    }
  }

  return new ReadableStream({
    async start(controller) {
      const reader = stream.getReader();

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          const chunk = decoder.decode(value, { stream: true });
          if (!chunk) continue;

          let output = "";
          parser.push(chunk, (frame) => {
            if (streamTerminated) return;
            dispatchFrame(frame);
            if (frame.terminatedByBlankLine && !streamTerminated) {
              enqueueLine("");
              needsBlankLineBeforeTextFlush = false;
            } else if (!streamTerminated && frame.data !== undefined) {
              needsBlankLineBeforeTextFlush = true;
            }
            output += drainTimeline();
            if (streamTerminated) {
              parser.stop();
            }
          });

          if (output) {
            controller.enqueue(encoder.encode(output));
          }

          if (streamTerminated) {
            try {
              await reader.cancel();
            } catch {
              // Cancellation cannot replace an already completed terminal response.
            }
            break;
          }
        }

        const tail = decoder.decode();
        let finalOutput = "";
        const danglingHeaderLines: string[] = [];

        const handleEofFrame = (frame: SSEFrame) => {
          if (streamTerminated) return;
          if (!frame.terminatedByBlankLine && frame.data === undefined && frame.lines.length > 0) {
            // Do not emit an incomplete trailing header block before synthetic text flushes,
            // otherwise a flushed delta would inherit the dangling `event:` line.
            danglingHeaderLines.push(...frame.lines);
            return;
          }
          dispatchFrame(frame);
          if (frame.terminatedByBlankLine && !streamTerminated) {
            enqueueLine("");
          } else if (!streamTerminated && frame.data !== undefined) {
            needsBlankLineBeforeTextFlush = true;
          }
          if (streamTerminated) {
            parser.stop();
          }
        };

        if (tail) {
          parser.push(tail, handleEofFrame);
        }
        parser.finish(handleEofFrame);

        releaseAllArgumentFrames();
        enqueueTextFlush();
        for (const line of danglingHeaderLines) enqueueLine(line);
        finalOutput += drainTimeline();

        if (finalOutput) {
          controller.enqueue(encoder.encode(finalOutput));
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
