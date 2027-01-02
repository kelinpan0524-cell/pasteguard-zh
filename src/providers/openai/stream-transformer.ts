import type { MaskingConfig } from "../../config";
import type { PlaceholderContext } from "../../masking/context";
import { createRestoreFormatter } from "../../masking/restore-policy";
import { StreamRestorer } from "../../masking/stream-restorer";
import { type SSEFrame, SSEFrameParser } from "../../protocols/sse/frame-parser";
import type { OpenAIContentPart } from "../../utils/content";

type EventMetadata = Record<string, unknown>;

const SYNTHETIC_EVENT_METADATA_KEYS = [
  "id",
  "object",
  "created",
  "model",
  "system_fingerprint",
  "service_tier",
] as const;

// Legacy delta.function_call shares the tool-call channels under an index no tool call uses.
const FUNCTION_CALL_INDEX = -1;

interface ToolArgumentChannel {
  choiceIndex: number;
  toolCallIndex: number;
  metadata: EventMetadata;
  restorer: StreamRestorer;
}

interface FlushedArgumentChannel {
  channel: ToolArgumentChannel;
  text: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function hasOtherDeltaFields(delta: Record<string, unknown>): boolean {
  for (const [key, value] of Object.entries(delta)) {
    if (key === "content" || key === "reasoning_content") continue;
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value) && value.length === 0) continue;
    return true;
  }
  return false;
}

function getSyntheticEventMetadata(event: Record<string, unknown>): EventMetadata {
  const metadata: EventMetadata = {};
  for (const key of SYNTHETIC_EVENT_METADATA_KEYS) {
    if (key in event) metadata[key] = event[key];
  }
  return metadata;
}

export function createUnmaskingStream(
  source: ReadableStream<Uint8Array>,
  piiContext: PlaceholderContext | undefined,
  config: MaskingConfig,
  secretsContext?: PlaceholderContext,
): ReadableStream<Uint8Array> {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  const parser = new SSEFrameParser({ earlyDoneSentinel: true, flushCompleteJson: true });
  const contentRestorers = new Map<number, StreamRestorer>();
  const reasoningRestorers = new Map<number, StreamRestorer>();
  const argumentChannelsByPosition = new Map<string, ToolArgumentChannel>();

  function getContentRestorer(choiceIndex: number): StreamRestorer {
    let restorer = contentRestorers.get(choiceIndex);
    if (!restorer) {
      restorer = new StreamRestorer({ piiContext, secretsContext, config });
      contentRestorers.set(choiceIndex, restorer);
    }
    return restorer;
  }

  function getReasoningRestorer(choiceIndex: number): StreamRestorer {
    let restorer = reasoningRestorers.get(choiceIndex);
    if (!restorer) {
      restorer = new StreamRestorer({ piiContext, secretsContext, config });
      reasoningRestorers.set(choiceIndex, restorer);
    }
    return restorer;
  }
  const formatValue = createRestoreFormatter(config);
  const formatArgumentValue = (original: string) =>
    JSON.stringify(formatValue ? formatValue(original) : original).slice(1, -1);
  const formatArgumentContext = (context: PlaceholderContext | undefined) =>
    context
      ? {
          ...context,
          mapping: Object.fromEntries(
            Object.entries(context.mapping).map(([placeholder, original]) => [
              placeholder,
              formatArgumentValue(original),
            ]),
          ),
        }
      : undefined;
  const argumentPiiContext = formatArgumentContext(piiContext);
  const argumentSecretsContext = formatArgumentContext(secretsContext);
  const argumentConfig = { ...config, show_markers: false };

  function getArgumentChannel(
    choiceIndex: number,
    toolCallIndex: number,
    metadata: EventMetadata,
  ): ToolArgumentChannel {
    const positionKey = `${choiceIndex}:${toolCallIndex}`;
    let channel = argumentChannelsByPosition.get(positionKey);

    if (!channel) {
      channel = {
        choiceIndex,
        toolCallIndex,
        metadata,
        restorer: new StreamRestorer({
          piiContext: argumentPiiContext,
          secretsContext: argumentSecretsContext,
          config: argumentConfig,
        }),
      };
      argumentChannelsByPosition.set(positionKey, channel);
    } else {
      channel.metadata = metadata;
    }

    return channel;
  }

  function restoreToolArguments(event: Record<string, unknown>): boolean {
    let restoredArguments = false;
    if (!Array.isArray(event.choices)) return restoredArguments;

    const metadata = getSyntheticEventMetadata(event);
    event.choices = event.choices.map((choiceValue) => {
      if (
        !isRecord(choiceValue) ||
        !isRecord(choiceValue.delta) ||
        typeof choiceValue.index !== "number"
      ) {
        return choiceValue;
      }

      const choiceIndex = choiceValue.index;
      const finishing =
        choiceValue.finish_reason !== null && choiceValue.finish_reason !== undefined;
      const { tool_calls, function_call } = choiceValue.delta;
      let calls: unknown[] = [
        ...(Array.isArray(tool_calls) ? tool_calls : []),
        ...(isRecord(function_call)
          ? [{ index: FUNCTION_CALL_INDEX, function: function_call }]
          : []),
      ].map((toolCallValue) => {
        if (
          !isRecord(toolCallValue) ||
          typeof toolCallValue.index !== "number" ||
          !isRecord(toolCallValue.function) ||
          typeof toolCallValue.function.arguments !== "string"
        ) {
          return toolCallValue;
        }

        restoredArguments = true;
        const channel = getArgumentChannel(choiceIndex, toolCallValue.index, metadata);
        let restored = channel.restorer.restoreChunk(toolCallValue.function.arguments);
        if (finishing) restored += channel.restorer.flush();

        return {
          ...toolCallValue,
          function: { ...toolCallValue.function, arguments: restored },
        };
      });

      if (finishing) {
        const flushedChannels = takeFlushedArgumentChannels(choiceIndex);
        if (flushedChannels.length > 0) {
          restoredArguments = true;
          calls = mergeFlushedArguments(calls, flushedChannels);
        }
      }

      if (calls.length === 0) return choiceValue;

      return {
        ...choiceValue,
        delta: { ...choiceValue.delta, ...toCallFields(calls) },
      };
    });

    return restoredArguments;
  }

  function toCallFields(calls: unknown[]): Record<string, unknown> {
    const isFunctionCall = (call: unknown) => isRecord(call) && call.index === FUNCTION_CALL_INDEX;
    const functionCall = calls.find(isFunctionCall) as Record<string, unknown> | undefined;
    const toolCalls = calls.filter((call) => !isFunctionCall(call));
    return {
      ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
      ...(functionCall ? { function_call: functionCall.function } : {}),
    };
  }

  function takeFlushedArgumentChannels(choiceIndex?: number): FlushedArgumentChannel[] {
    const flushedChannels: FlushedArgumentChannel[] = [];

    for (const channel of argumentChannelsByPosition.values()) {
      if (choiceIndex !== undefined && channel.choiceIndex !== choiceIndex) continue;
      const text = channel.restorer.flush();
      if (text) flushedChannels.push({ channel, text });
    }

    return flushedChannels;
  }

  function mergeFlushedArguments(
    toolCalls: unknown[],
    flushedChannels: FlushedArgumentChannel[],
  ): unknown[] {
    const merged = [...toolCalls];

    for (const { channel, text } of flushedChannels) {
      const existingIndex = merged.findIndex(
        (toolCall) => isRecord(toolCall) && toolCall.index === channel.toolCallIndex,
      );

      if (existingIndex === -1) {
        merged.push({
          index: channel.toolCallIndex,
          function: { arguments: text },
        });
        continue;
      }

      const toolCall = merged[existingIndex] as Record<string, unknown>;
      const functionCall = isRecord(toolCall.function) ? toolCall.function : {};
      const argumentsPrefix =
        typeof functionCall.arguments === "string" ? functionCall.arguments : "";
      merged[existingIndex] = {
        ...toolCall,
        function: { ...functionCall, arguments: argumentsPrefix + text },
      };
    }

    return merged;
  }

  return new ReadableStream({
    async start(controller) {
      const reader = source.getReader();
      let terminated = false;
      let needsBlankLineBeforeSyntheticFlush = false;

      function enqueueRaw(text: string) {
        if (!text) return;
        controller.enqueue(encoder.encode(text));
        needsBlankLineBeforeSyntheticFlush = !text.endsWith("\n\n");
      }

      function enqueueEvent(
        event: Record<string, unknown>,
        headers: string[] = [],
        isSynthetic = false,
      ) {
        const prefix = isSynthetic && needsBlankLineBeforeSyntheticFlush ? "\n" : "";
        const headerBlock = headers.length > 0 ? `${headers.join("\n")}\n` : "";
        enqueueRaw(`${prefix}${headerBlock}data: ${JSON.stringify(event)}\n\n`);
      }

      function flushArgumentChannels() {
        for (const { channel, text } of takeFlushedArgumentChannels()) {
          enqueueEvent(
            {
              ...channel.metadata,
              choices: [
                {
                  index: channel.choiceIndex,
                  delta: toCallFields([
                    { index: channel.toolCallIndex, function: { arguments: text } },
                  ]),
                  finish_reason: null,
                },
              ],
            },
            [],
            true,
          );
        }
      }

      function flushReasoning() {
        for (const [choiceIndex, reasoningRestorer] of reasoningRestorers.entries()) {
          const flushed = reasoningRestorer.flush();

          if (flushed) {
            enqueueEvent(
              {
                id: `flush-reasoning-${Date.now()}`,
                object: "chat.completion.chunk",
                created: Math.floor(Date.now() / 1000),
                choices: [
                  {
                    index: choiceIndex,
                    delta: { reasoning_content: flushed },
                    finish_reason: null,
                  },
                ],
              },
              [],
              true,
            );
          }
        }
      }

      function flushContent() {
        for (const [choiceIndex, contentRestorer] of contentRestorers.entries()) {
          const flushed = contentRestorer.flush();

          if (flushed) {
            enqueueEvent(
              {
                id: `flush-${Date.now()}`,
                object: "chat.completion.chunk",
                created: Math.floor(Date.now() / 1000),
                choices: [
                  {
                    index: choiceIndex,
                    delta: { content: flushed },
                    finish_reason: null,
                  },
                ],
              },
              [],
              true,
            );
          }
        }
      }

      function processFrame(frame: SSEFrame) {
        if (terminated) return;

        if (frame.data === undefined) {
          if (frame.lines.length > 0) {
            enqueueRaw(`${frame.lines.join("\n")}\n${frame.terminatedByBlankLine ? "\n" : ""}`);
          }
          return;
        }

        if (frame.isDoneSentinel || frame.data === "[DONE]") {
          flushArgumentChannels();
          flushReasoning();
          flushContent();
          terminated = true;
          parser.stop();
          const prefix = needsBlankLineBeforeSyntheticFlush ? "\n" : "";
          const headerBlock = frame.headers.length > 0 ? `${frame.headers.join("\n")}\n` : "";
          enqueueRaw(`${prefix}${headerBlock}data: [DONE]\n\n`);
          return;
        }

        try {
          const parsed = JSON.parse(frame.data);
          const hasRestoredToolArguments = isRecord(parsed) && restoreToolArguments(parsed);

          let touchedTextDelta = false;
          let modifiedTextDelta = false;
          let hasVisibleTextDelta = false;
          let hasFinishingChoice = false;
          let hasOtherPayload =
            isRecord(parsed) && isRecord(parsed.usage) && Object.keys(parsed.usage).length > 0;

          if (isRecord(parsed) && Array.isArray(parsed.choices)) {
            for (let idx = 0; idx < parsed.choices.length; idx++) {
              const choiceValue = parsed.choices[idx];
              if (!isRecord(choiceValue)) continue;
              if (choiceValue.logprobs !== null && choiceValue.logprobs !== undefined) {
                hasOtherPayload = true;
              }
              if (!isRecord(choiceValue.delta)) continue;

              const choiceIndex = typeof choiceValue.index === "number" ? choiceValue.index : idx;
              const finishing =
                choiceValue.finish_reason !== null && choiceValue.finish_reason !== undefined;
              if (finishing) hasFinishingChoice = true;
              const delta = choiceValue.delta;
              if (hasOtherDeltaFields(delta)) hasOtherPayload = true;
              const reasoning = delta.reasoning_content;
              const content = delta.content;

              if (typeof reasoning === "string" && reasoning !== "") {
                touchedTextDelta = true;
                const reasoningRestorer = getReasoningRestorer(choiceIndex);
                let restoredReasoning = reasoningRestorer.restoreChunk(reasoning);
                if (finishing) restoredReasoning += reasoningRestorer.flush();
                if (restoredReasoning !== reasoning) modifiedTextDelta = true;
                delta.reasoning_content = restoredReasoning;
                if (restoredReasoning) hasVisibleTextDelta = true;
              } else if (finishing) {
                const flushedReasoning = reasoningRestorers.get(choiceIndex)?.flush();
                if (flushedReasoning) {
                  touchedTextDelta = true;
                  modifiedTextDelta = true;
                  hasVisibleTextDelta = true;
                  delta.reasoning_content = flushedReasoning;
                }
              }

              if (typeof content === "string" && content !== "") {
                touchedTextDelta = true;
                const contentRestorer = getContentRestorer(choiceIndex);
                let text = contentRestorer.restoreChunk(content);
                if (finishing) text += contentRestorer.flush();
                if (text !== content) modifiedTextDelta = true;
                delta.content = text;
                if (text) hasVisibleTextDelta = true;
              } else if (Array.isArray(content)) {
                touchedTextDelta = true;
                const contentRestorer = getContentRestorer(choiceIndex);
                let arrayChanged = false;
                const processedContent = content.flatMap((part: OpenAIContentPart) => {
                  if (part.type !== "text" || typeof part.text !== "string") {
                    return [part];
                  }

                  const text = contentRestorer.restoreChunk(part.text);

                  if (!text) {
                    arrayChanged = true;
                    return [];
                  }

                  if (text !== part.text) arrayChanged = true;
                  return [{ ...part, text }];
                });
                if (finishing) {
                  const flushedContent = contentRestorer.flush();
                  if (flushedContent) {
                    arrayChanged = true;
                    processedContent.push({ type: "text", text: flushedContent });
                  }
                }

                if (arrayChanged) modifiedTextDelta = true;
                delta.content = processedContent;
                if (processedContent.length > 0) hasVisibleTextDelta = true;
              } else if (finishing) {
                const flushedContent = contentRestorers.get(choiceIndex)?.flush();
                if (flushedContent) {
                  touchedTextDelta = true;
                  modifiedTextDelta = true;
                  hasVisibleTextDelta = true;
                  delta.content = flushedContent;
                }
              }
            }
          }

          if (touchedTextDelta) {
            if (
              hasVisibleTextDelta ||
              hasRestoredToolArguments ||
              hasFinishingChoice ||
              hasOtherPayload
            ) {
              if (!modifiedTextDelta && !hasRestoredToolArguments) {
                enqueueRaw(`${frame.lines.join("\n")}\n\n`);
              } else {
                enqueueEvent(parsed, frame.headers);
              }
            } else {
              // Preserve stream-level metadata (`id:`, `retry:`, comments) when text is buffered,
              // while avoiding leaking an orphan `event:` line without `data:`.
              const metadataHeaders = frame.headers.filter(
                (header) => !header.startsWith("event:"),
              );
              if (metadataHeaders.length > 0) {
                enqueueRaw(`${metadataHeaders.join("\n")}\n`);
              }
            }
          } else if (hasRestoredToolArguments) {
            enqueueEvent(parsed, frame.headers);
          } else {
            enqueueRaw(`${frame.lines.join("\n")}\n\n`);
          }
        } catch {
          enqueueRaw(`${frame.lines.join("\n")}\n${frame.terminatedByBlankLine ? "\n" : ""}`);
        }
      }

      try {
        while (true) {
          const { done, value } = await reader.read();

          if (done) {
            const tail = decoder.decode();
            const danglingHeaderLines: string[] = [];

            const handleEofFrame = (frame: SSEFrame) => {
              if (terminated) return;
              if (
                !frame.terminatedByBlankLine &&
                frame.data === undefined &&
                frame.lines.length > 0
              ) {
                danglingHeaderLines.push(...frame.lines);
                return;
              }
              processFrame(frame);
            };

            if (tail) {
              parser.push(tail, handleEofFrame);
            }
            parser.finish(handleEofFrame);

            if (!terminated) {
              flushArgumentChannels();
              flushReasoning();
              flushContent();
            }
            if (danglingHeaderLines.length > 0) {
              enqueueRaw(`${danglingHeaderLines.join("\n")}\n`);
            }
            controller.close();
            break;
          }

          const chunk = decoder.decode(value, { stream: true });
          if (chunk) {
            parser.push(chunk, processFrame);
          }

          if (terminated) {
            await reader.cancel().catch(() => undefined);
            controller.close();
            break;
          }
        }
      } catch (error) {
        controller.error(error);
      } finally {
        reader.releaseLock();
      }
    },
  });
}
