import { describe, expect, test } from "bun:test";
import type { MaskingConfig } from "../../config";
import { createPlaceholderContext, type PlaceholderContext } from "../../masking/context";
import { createResponsesUnmaskingStream } from "./stream-transformer";

const defaultConfig: MaskingConfig = {
  show_markers: false,
  marker_text: "[protected]",
  non_restorable_types: ["COMMON_SECRET"],
  secrets_irreversible: true,
  mask_tool_descriptions: true,
  allowlist: [],
  denylist: [],
};

function context(mapping: Record<string, string>): PlaceholderContext {
  const ctx = createPlaceholderContext();
  ctx.mapping = mapping;
  return ctx;
}

function createSSEStream(chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let index = 0;

  return new ReadableStream({
    pull(controller) {
      if (index < chunks.length) {
        controller.enqueue(encoder.encode(chunks[index]));
        index++;
      } else {
        controller.close();
      }
    },
  });
}

async function consumeStream(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let result = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    result += decoder.decode(value, { stream: true });
  }

  return result;
}

function dataEvent(event: Record<string, unknown>): string {
  return `data: ${JSON.stringify(event)}\n\n`;
}

function codexDelta(text: string): string {
  return dataEvent({ type: "response.output_text.delta", delta: text });
}

function functionCallDelta(
  itemId: string,
  outputIndex: number,
  delta: string,
  metadata: Record<string, unknown> = {},
): string {
  return dataEvent({
    type: "response.function_call_arguments.delta",
    item_id: itemId,
    output_index: outputIndex,
    delta,
    ...metadata,
  });
}

type DataEvent = Record<string, unknown>;
type DataTimelineEntry = DataEvent | "[DONE]";

function dataTimeline(stream: string): DataTimelineEntry[] {
  return stream
    .split("\n")
    .filter((line) => line.startsWith("data: "))
    .map((line) => (line === "data: [DONE]" ? "[DONE]" : JSON.parse(line.slice(6))));
}

function dataEvents(stream: string): DataEvent[] {
  return dataTimeline(stream).filter((event): event is DataEvent => event !== "[DONE]");
}

function metadataOccurrences(timeline: DataTimelineEntry[], trace: string): number {
  return timeline.filter(
    (event) =>
      event !== "[DONE]" && (event.metadata as { trace?: string } | undefined)?.trace === trace,
  ).length;
}

function streamedArguments(events: Array<Record<string, unknown>>, itemId: string): string {
  return events
    .filter(
      (event) =>
        event.type === "response.function_call_arguments.delta" && event.item_id === itemId,
    )
    .map((event) => event.delta)
    .join("");
}

describe("createResponsesUnmaskingStream", () => {
  test("restores complete placeholders", async () => {
    const piiContext = context({ "[[EMAIL_ADDRESS_1]]": "jane@example.com" });
    const source = createSSEStream([codexDelta("Email [[EMAIL_ADDRESS_1]]")]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    );

    expect(result).toContain("Email jane@example.com");
  });

  test("buffers placeholders split across SSE events", async () => {
    const piiContext = context({ "[[EMAIL_ADDRESS_1]]": "jane@example.com" });
    const source = createSSEStream([codexDelta("Email [[EMAIL_"), codexDelta("ADDRESS_1]] done")]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    );

    expect(result).toContain("jane@example.com done");
    expect(result).not.toContain("[[EMAIL_ADDRESS_1]]");
  });

  test("restores PII and secrets with markers", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const secretsContext = context({ "[[API_KEY_SK_1]]": "sk-secret" });
    const source = createSSEStream([codexDelta("[[PERSON_1]] used [[API_KEY_SK_1]]")]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(
        source,
        piiContext,
        { ...defaultConfig, show_markers: true },
        secretsContext,
      ),
    );

    expect(result).toContain("[protected]Jane used [protected]sk-secret");
  });

  test("restores fragmented function arguments with JSON-safe escaping", async () => {
    const person = 'Jane "JJ" \\vault\nline\t\u0001 café 😀 [[marker-like]]';
    const secret = 'sk-"quoted"\\path\r\nnext';
    const piiContext = context({ "[[PERSON_1]]": person });
    const secretsContext = context({ "[[API_KEY_SK_1]]": secret });
    const source = createSSEStream([
      functionCallDelta("fc_1", 2, '{"nested":{"person":"[[PER', {
        sequence_number: 10,
        trace: "keep-me",
      }),
      functionCallDelta("fc_1", 2, 'SON_1]]"},"values":["[[API_KEY_', { sequence_number: 11 }),
      functionCallDelta("fc_1", 2, 'SK_1]]"]}', { sequence_number: 12 }),
    ]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(
        source,
        piiContext,
        { ...defaultConfig, show_markers: true },
        secretsContext,
      ),
    );
    const events = dataEvents(result);

    expect(events.map(({ delta: _delta, ...event }) => event)).toEqual([
      {
        type: "response.function_call_arguments.delta",
        item_id: "fc_1",
        output_index: 2,
        sequence_number: 10,
        trace: "keep-me",
      },
      {
        type: "response.function_call_arguments.delta",
        item_id: "fc_1",
        output_index: 2,
        sequence_number: 11,
      },
      {
        type: "response.function_call_arguments.delta",
        item_id: "fc_1",
        output_index: 2,
        sequence_number: 12,
      },
    ]);
    expect(JSON.parse(streamedArguments(events, "fc_1"))).toEqual({
      nested: { person: `[protected]${person}` },
      values: [`[protected]${secret}`],
    });
  });

  test("keeps interleaved function-call restoration state independent", async () => {
    const piiContext = context({
      "[[EMAIL_ADDRESS_1]]": "one@example.com",
      "[[EMAIL_ADDRESS_2]]": "two@example.com",
    });
    const source = createSSEStream([
      functionCallDelta("fc_a", 0, '{"email":"[[EMAIL_'),
      functionCallDelta("fc_b", 1, '{"email":"[[EMAIL_ADDRESS_2]]"}'),
      functionCallDelta("fc_a", 0, 'ADDRESS_1]]"}'),
    ]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    );
    const events = dataEvents(result);

    expect(JSON.parse(streamedArguments(events, "fc_a"))).toEqual({
      email: "one@example.com",
    });
    expect(JSON.parse(streamedArguments(events, "fc_b"))).toEqual({
      email: "two@example.com",
    });
    expect(events.map((event) => [event.item_id, event.output_index])).toEqual([
      ["fc_a", 0],
      ["fc_b", 1],
      ["fc_a", 0],
    ]);
  });

  test("restores finalized function arguments in protocol completion events", async () => {
    const piiContext = context({ "[[PERSON_1]]": 'Jane "JJ"' });
    const serialized = JSON.stringify({ person: "[[PERSON_1]]" });
    const source = createSSEStream([
      dataEvent({
        type: "response.function_call_arguments.done",
        item_id: "fc_done",
        output_index: 0,
        name: "lookup",
        arguments: serialized,
        sequence_number: 1,
        metadata: { trace: "keep-done-metadata" },
      }),
      dataEvent({
        type: "response.output_item.done",
        output_index: 1,
        item: {
          id: "fc_item",
          type: "function_call",
          call_id: "call_item",
          name: "lookup",
          arguments: serialized,
          status: "completed",
        },
        sequence_number: 2,
      }),
      dataEvent({
        type: "response.completed",
        response: {
          id: "resp_1",
          output: [
            {
              id: "fc_completed",
              type: "function_call",
              call_id: "call_completed",
              name: "lookup",
              arguments: serialized,
            },
          ],
        },
        sequence_number: 3,
      }),
    ]);

    const events = dataEvents(
      await consumeStream(createResponsesUnmaskingStream(source, piiContext, defaultConfig)),
    );

    const { arguments: doneArguments, ...doneEvent } = events[0];
    expect(doneEvent).toEqual({
      type: "response.function_call_arguments.done",
      item_id: "fc_done",
      output_index: 0,
      name: "lookup",
      sequence_number: 1,
      metadata: { trace: "keep-done-metadata" },
    });
    expect(JSON.parse(doneArguments as string)).toEqual({ person: 'Jane "JJ"' });
    expect(JSON.parse((events[1].item as { arguments: string }).arguments)).toEqual({
      person: 'Jane "JJ"',
    });
    const completedCall = (events[2].response as { output: Array<{ arguments: string }> })
      .output[0];
    expect(JSON.parse(completedCall.arguments)).toEqual({ person: 'Jane "JJ"' });
    expect(events.map((event) => event.sequence_number)).toEqual([1, 2, 3]);
  });

  test("joins folded tool data across reads without joining separate malformed events", async () => {
    const key = "[[PERSON_7]]";
    const args = (name: string) => JSON.stringify({ name, note: "[REDACTED_COMMON_SECRET]" });
    const frame = (name: string) => functionCallDelta("fc", 0, args(name));
    const folded = frame(key).replace(",", ",\n: keep\ndata:").replaceAll("\n", "\r\n");
    const broken = frame(key).replace(",", ",\n\ndata:");
    const requests: Record<string, string>[] = [{ [key]: 'A"B' }, {}];
    for (const mapping of requests) {
      const source = createSSEStream([broken, ...folded, "data: [DONE]\n\n"]);
      const result = await consumeStream(
        createResponsesUnmaskingStream(source, context(mapping), defaultConfig),
      );
      expect(result).toBe(`${broken}: keep\n${frame(mapping[key] ?? key)}data: [DONE]\n\n`);
    }
  });

  test("dispatches folded item.done on bare CR CR before EOF and counts split CRLF once", async () => {
    const key = "[[" + "ORG_NAME_abc123]]";
    const name = "合成星屿机构";
    const frame = (text: string) =>
      `event: response.output_item.done\n${dataEvent({
        type: "response.output_item.done",
        item: { type: "message", content: [{ type: "output_text", text }] },
      })}`;
    const folded = frame(key).replace(",", ",\ndata: ");
    let upstream!: ReadableStreamDefaultController<Uint8Array>;
    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        upstream = controller;
      },
    });
    const ctx = context({ [key]: name });
    const reader = createResponsesUnmaskingStream(source, ctx, defaultConfig).getReader();
    const send = (chunk: string) => upstream.enqueue(new TextEncoder().encode(chunk));
    try {
      for (const ending of ["\r\n", "\r"]) {
        for (const chunk of folded.replaceAll("\n", ending).split(/(?<=\r)/)) send(chunk);
        let received = "";
        const decoder = new TextDecoder();
        while (!received.endsWith("\n\n")) {
          const { value, done } = await reader.read();
          if (done) break;
          received += decoder.decode(value, { stream: true });
        }
        expect(received).toBe(frame(name));
      }
    } finally {
      upstream.close();
    }
    expect((await reader.read()).done).toBe(true);
  }, 1000);

  test("forwards heartbeat and single-line delta while upstream is open", async () => {
    let upstream!: ReadableStreamDefaultController<Uint8Array>;
    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        upstream = controller;
      },
    });
    const reader = createResponsesUnmaskingStream(source, context({}), defaultConfig).getReader();
    try {
      for (const chunk of [": ping\n\n", codexDelta("ok"), "data: [DONE]\n\n"]) {
        upstream.enqueue(new TextEncoder().encode(chunk));
        const decoder = new TextDecoder();
        let received = "";
        while (!received.endsWith("\n\n")) {
          const { done, value } = await reader.read();
          if (done) break;
          received += decoder.decode(value, { stream: true });
        }
        expect(received).toBe(chunk);
      }
      expect((await reader.read()).done).toBe(true);
    } finally {
      if (upstream.desiredSize) upstream.close();
    }
  });

  test("keeps EOF synthetic text flush separated from unterminated data frame and dangling headers", async () => {
    const piiContext = context({ "[[ORG_NAME_1]]": "合成星屿机构" });

    // Case 1: EOF without trailing blank line while a partial placeholder is buffered
    const unterminated = `event: response.output_text.delta\ndata: ${JSON.stringify({
      type: "response.output_text.delta",
      delta: "Hello [[ORG",
    })}\n`;
    const unterminatedOut = await consumeStream(
      createResponsesUnmaskingStream(createSSEStream([unterminated]), piiContext, defaultConfig),
    );
    const unterminatedFrames = unterminatedOut.split("\n\n").filter(Boolean);
    expect(unterminatedFrames).toHaveLength(2);
    for (const frame of unterminatedFrames) {
      const data = frame
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.replace(/^data: ?/, ""))
        .join("\n");
      expect(() => JSON.parse(data)).not.toThrow();
    }
    expect(
      dataEvents(unterminatedOut)
        .map((event) => event.delta)
        .join(""),
    ).toBe("Hello [[ORG");

    // Case 2: Trailing dangling event header at EOF must not steal the flushed delta
    const danglingHeader = `${dataEvent({
      type: "response.output_text.delta",
      delta: "[",
    })}event: response.completed\n`;
    const danglingOut = await consumeStream(
      createResponsesUnmaskingStream(createSSEStream([danglingHeader]), piiContext, defaultConfig),
    );
    expect(danglingOut).toBe(
      `${dataEvent({
        type: "response.output_text.delta",
        delta: "",
      })}${dataEvent({
        type: "response.output_text.delta",
        delta: "[",
      })}event: response.completed\n`,
    );
  });

  test("passes malformed JSON and done events through", async () => {
    const source = createSSEStream(["data: not-json\n\n", "data: [DONE]\n\n"]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(source, undefined, defaultConfig),
    );

    expect(result).toContain("data: not-json");
    expect(result).toContain("data: [DONE]");
  });

  test("flushes output text without replaying upstream event metadata", async () => {
    const piiContext = context({ "[[EMAIL_ADDRESS_1]]": "jane@example.com" });
    const source = createSSEStream([
      dataEvent({
        type: "response.output_text.delta",
        item_id: "msg_1",
        output_index: 3,
        content_index: 0,
        delta: "Email [[EMAIL",
        sequence_number: 7,
        metadata: { trace: "text-once" },
      }),
      "data: [DONE]\n\n",
    ]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    );
    const timeline = dataTimeline(result);

    expect(timeline).toEqual([
      {
        type: "response.output_text.delta",
        item_id: "msg_1",
        output_index: 3,
        content_index: 0,
        delta: "Email ",
        sequence_number: 7,
        metadata: { trace: "text-once" },
      },
      { type: "response.output_text.delta", delta: "[[EMAIL" },
      "[DONE]",
    ]);
    expect(metadataOccurrences(timeline, "text-once")).toBe(1);
    expect(
      timeline.filter((event) => event !== "[DONE]" && event.sequence_number === 7),
    ).toHaveLength(1);
  });

  test("flushes pending data and closes promptly when the source stays open after DONE", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const encoder = new TextEncoder();
    let sourceCancelled = false;
    let closeSource = () => {};
    const sourcePayload = [
      dataEvent({
        type: "response.output_text.delta",
        delta: "[",
        item_id: "msg_1",
        output_index: 0,
        sequence_number: 60,
        metadata: { trace: "text-once" },
      }),
      functionCallDelta("fc_1", 1, '{"name":"[[PERSON_1]]","tail":"[', {
        sequence_number: 70,
        metadata: { trace: "argument-once" },
      }),
      "data: [DONE]\n\n",
      "data: [DONE]\n\n",
      dataEvent({
        type: "response.completed",
        response: { id: "resp_late", output: [] },
        sequence_number: 80,
      }),
    ].join("");
    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        closeSource = () => controller.close();
        controller.enqueue(encoder.encode(sourcePayload));
      },
      cancel() {
        sourceCancelled = true;
      },
    });

    let result: string | undefined;
    const completion = consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    ).then((value) => {
      result = value;
    });
    await Promise.race([completion, Bun.sleep(250)]);
    const terminalReadCompleted = result !== undefined;
    if (!terminalReadCompleted) {
      closeSource();
      await completion;
    }

    expect(terminalReadCompleted).toBe(true);
    const timeline = dataTimeline(result!);

    expect(timeline).toEqual([
      {
        type: "response.output_text.delta",
        delta: "",
        item_id: "msg_1",
        output_index: 0,
        sequence_number: 60,
        metadata: { trace: "text-once" },
      },
      {
        type: "response.function_call_arguments.delta",
        item_id: "fc_1",
        output_index: 1,
        delta: '{"name":"Jane","tail":"[',
        sequence_number: 70,
        metadata: { trace: "argument-once" },
      },
      { type: "response.output_text.delta", delta: "[" },
      "[DONE]",
    ]);
    expect(sourceCancelled).toBe(true);
    expect(timeline.map((event) => (event === "[DONE]" ? event : event.sequence_number))).toEqual([
      60,
      70,
      undefined,
      "[DONE]",
    ]);
    expect(metadataOccurrences(timeline, "text-once")).toBe(1);
    expect(metadataOccurrences(timeline, "argument-once")).toBe(1);
    expect(
      timeline
        .filter(
          (event): event is DataEvent =>
            event !== "[DONE]" && event.type === "response.output_text.delta",
        )
        .map((event) => event.delta)
        .join(""),
    ).toBe("[");
    expect(timeline.at(-1)).toBe("[DONE]");
  });

  test("keeps terminal output when source cancellation rejects", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const encoder = new TextEncoder();
    let cancelAttempts = 0;
    const sourcePayload = [
      dataEvent({
        type: "response.output_text.delta",
        delta: "[",
        item_id: "msg_cancel_error",
        output_index: 0,
        sequence_number: 90,
      }),
      functionCallDelta("fc_cancel_error", 1, '{"name":"[[PERSON_1]]","tail":"[', {
        sequence_number: 100,
      }),
      "data: [DONE]\n\n",
      "data: [DONE]\n\n",
      dataEvent({
        type: "response.completed",
        response: { id: "resp_late", output: [] },
        sequence_number: 110,
      }),
    ].join("");
    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(sourcePayload));
      },
      cancel() {
        cancelAttempts++;
        throw new Error("cancel failed");
      },
    });
    const transformed = createResponsesUnmaskingStream(source, piiContext, defaultConfig);

    await Bun.sleep(20);
    const timeline = dataTimeline(await consumeStream(transformed));

    expect(timeline).toEqual([
      {
        type: "response.output_text.delta",
        delta: "",
        item_id: "msg_cancel_error",
        output_index: 0,
        sequence_number: 90,
      },
      {
        type: "response.function_call_arguments.delta",
        item_id: "fc_cancel_error",
        output_index: 1,
        delta: '{"name":"Jane","tail":"[',
        sequence_number: 100,
      },
      { type: "response.output_text.delta", delta: "[" },
      "[DONE]",
    ]);
    expect(cancelAttempts).toBe(1);
    expect(timeline.at(-1)).toBe("[DONE]");
  });

  test("flushes interleaved unfinished calls once at stream end", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const source = createSSEStream([
      functionCallDelta("fc_a", 0, '{"name":"[[PER', {
        sequence_number: 4,
        metadata: { trace: "stream-end-a-once" },
      }),
      functionCallDelta("fc_b", 1, '{"name":"[[PERSON', {
        sequence_number: 5,
        metadata: { trace: "stream-end-b-once" },
      }),
    ]);

    const timeline = dataTimeline(
      await consumeStream(createResponsesUnmaskingStream(source, piiContext, defaultConfig)),
    );

    expect(
      timeline.map((event) =>
        event === "[DONE]"
          ? event
          : [event.sequence_number, event.item_id, event.output_index, event.delta],
      ),
    ).toEqual([
      [4, "fc_a", 0, '{"name":"[[PER'],
      [5, "fc_b", 1, '{"name":"[[PERSON'],
    ]);
    for (const trace of ["stream-end-a-once", "stream-end-b-once"]) {
      expect(metadataOccurrences(timeline, trace)).toBe(1);
    }
  });

  test("rewrites a buffered argument delta once before its done event", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const source = createSSEStream([
      functionCallDelta("fc_done", 3, '{"name":"[[PER', {
        sequence_number: 40,
        metadata: { trace: "delta-once" },
      }),
      dataEvent({
        type: "response.function_call_arguments.done",
        item_id: "fc_done",
        output_index: 3,
        name: "save_name",
        arguments: JSON.stringify({ name: "[[PERSON_1]]" }),
        sequence_number: 41,
        metadata: { trace: "done-once" },
      }),
      "data: [DONE]\n\n",
    ]);

    const result = await consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    );
    const timeline = dataTimeline(result);

    expect(timeline.map((event) => (event === "[DONE]" ? event : event.sequence_number))).toEqual([
      40,
      41,
      "[DONE]",
    ]);
    expect(metadataOccurrences(timeline, "delta-once")).toBe(1);
    expect(metadataOccurrences(timeline, "done-once")).toBe(1);
    expect((timeline[0] as Record<string, unknown>).delta).toBe('{"name":"[[PER');
    expect(JSON.parse((timeline[1] as Record<string, unknown>).arguments as string)).toEqual({
      name: "Jane",
    });
    expect(timeline.at(-1)).toBe("[DONE]");
  });

  test("rewrites a buffered argument delta once before stream end", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const source = createSSEStream([
      functionCallDelta("fc_end", 4, '{"name":"[[PERSON', {
        sequence_number: 50,
        metadata: { trace: "stream-end-once" },
      }),
      "data: [DONE]\n\n",
    ]);

    const timeline = dataTimeline(
      await consumeStream(createResponsesUnmaskingStream(source, piiContext, defaultConfig)),
    );

    expect(timeline.map((event) => (event === "[DONE]" ? event : event.sequence_number))).toEqual([
      50,
      "[DONE]",
    ]);
    expect(metadataOccurrences(timeline, "stream-end-once")).toBe(1);
    expect((timeline[0] as Record<string, unknown>).delta).toBe('{"name":"[[PERSON');
    expect(timeline.at(-1)).toBe("[DONE]");
  });

  test("does not corrupt complete snapshot events with trailing bracket buffered from text deltas", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const source = createSSEStream([
      dataEvent({
        type: "response.output_text.delta",
        item_id: "msg_1",
        output_index: 0,
        content_index: 0,
        delta: "Hello [[PERSON_1]] [",
      }),
      dataEvent({
        type: "response.output_text.done",
        item_id: "msg_1",
        output_index: 0,
        content_index: 0,
        text: "Hello [[PERSON_1]] [",
      }),
      dataEvent({
        type: "response.output_item.done",
        output_index: 0,
        item: {
          id: "msg_1",
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "Hello [[PERSON_1]] [" }],
        },
      }),
      dataEvent({
        type: "response.completed",
        response: {
          id: "resp_1",
          output: [
            {
              id: "msg_1",
              type: "message",
              role: "assistant",
              content: [{ type: "output_text", text: "Hello [[PERSON_1]] [" }],
            },
          ],
        },
      }),
      "data: [DONE]\n\n",
    ]);

    const timeline = dataTimeline(
      await consumeStream(createResponsesUnmaskingStream(source, piiContext, defaultConfig)),
    );
    const events = timeline.filter((e): e is DataEvent => e !== "[DONE]");

    const deltaConcat = events
      .filter((e) => e.type === "response.output_text.delta")
      .map((e) => e.delta)
      .join("");
    const doneEvent = events.find((e) => e.type === "response.output_text.done");
    const itemDone = events.find((e) => e.type === "response.output_item.done");
    const completed = events.find((e) => e.type === "response.completed");

    expect(deltaConcat).toBe("Hello Jane [");
    expect(doneEvent?.text).toBe("Hello Jane [");
    expect(itemDone).toBeDefined();
    expect((itemDone!.item as { content: Array<{ text: string }> }).content[0].text).toBe(
      "Hello Jane [",
    );
    expect(completed).toBeDefined();
    expect(
      (
        completed!.response as {
          output: Array<{ content: Array<{ text: string }> }>;
        }
      ).output[0].content[0].text,
    ).toBe("Hello Jane [");
  });

  test("isolates reasoning deltas from output text deltas and handles CRLF / space-less SSE data", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const source = createSSEStream([
      `data:${JSON.stringify({ type: "response.reasoning_summary_text.delta", item_id: "rs_1", output_index: 0, summary_index: 0, delta: "Think [" })}\r\n\r\n`,
      `data:${JSON.stringify({ type: "response.output_text.delta", item_id: "msg_1", output_index: 1, content_index: 0, delta: "Hi [[PERSON_1]]" })}\r\n\r\n`,
      "data:[DONE]\r\n\r\n",
    ]);

    const timeline = dataTimeline(
      await consumeStream(createResponsesUnmaskingStream(source, piiContext, defaultConfig)),
    );
    const events = timeline.filter((e): e is DataEvent => e !== "[DONE]");

    const outputText = events
      .filter((e) => e.type === "response.output_text.delta")
      .map((e) => e.delta)
      .join("");
    const reasoningText = events
      .filter((e) => e.type === "response.reasoning_summary_text.delta")
      .map((e) => e.delta)
      .join("");

    expect(outputText).toBe("Hi Jane");
    expect(reasoningText).toBe("Think [");
    expect(timeline.at(-1)).toBe("[DONE]");
  });

  test("preserves SSE event headers when flushing buffered text before done and does not cross-flush incompatible streams", async () => {
    const piiContext = context({ "[[PERSON_1]]": "Jane" });
    const source = createSSEStream([
      `event: response.output_text.delta\ndata: ${JSON.stringify({
        type: "response.output_text.delta",
        item_id: "msg_a",
        output_index: 0,
        content_index: 0,
        delta: "A [[PER",
      })}\n\n`,
      // Unrelated stream B finishes without prior deltas: must NOT prematurely flush stream A!
      `event: response.output_text.done\ndata: ${JSON.stringify({
        type: "response.output_text.done",
        item_id: "msg_b",
        output_index: 1,
        content_index: 0,
        text: "B [[PERSON_1]]",
      })}\n\n`,
      `event: response.output_text.delta\ndata: ${JSON.stringify({
        type: "response.output_text.delta",
        item_id: "msg_a",
        output_index: 0,
        content_index: 0,
        delta: "SON_1]] [",
      })}\n\n`,
      `event: response.output_text.done\ndata: ${JSON.stringify({
        type: "response.output_text.done",
        item_id: "msg_a",
        output_index: 0,
        content_index: 0,
        text: "A [[PERSON_1]] [",
      })}\n\n`,
      "data: [DONE]\n\n",
    ]);

    const raw = await consumeStream(
      createResponsesUnmaskingStream(source, piiContext, defaultConfig),
    );
    const frames = raw
      .split("\n\n")
      .map((f) => f.trim())
      .filter(Boolean);

    // Every frame with an `event:` line must match its paired `data:` payload's `type`!
    for (const frame of frames) {
      const lines = frame.split("\n");
      const eventLine = lines.find((l) => l.startsWith("event: "));
      const dataLine = lines.find((l) => l.startsWith("data: "));
      if (eventLine && dataLine && dataLine !== "data: [DONE]") {
        const parsed = JSON.parse(dataLine.slice(6)) as { type: string };
        expect(eventLine).toBe(`event: ${parsed.type}`);
      }
    }

    const events = dataEvents(raw);
    const streamAText = events
      .filter(
        (e) =>
          e.type === "response.output_text.delta" &&
          e.item_id === "msg_a" &&
          e.output_index === 0 &&
          e.content_index === 0,
      )
      .map((e) => e.delta)
      .join("");
    const doneA = events.find(
      (e) => e.type === "response.output_text.done" && e.item_id === "msg_a",
    );
    const doneB = events.find(
      (e) => e.type === "response.output_text.done" && e.item_id === "msg_b",
    );

    expect(streamAText).toBe("A Jane [");
    expect(doneA?.text).toBe("A Jane [");
    expect(doneB?.text).toBe("B Jane");
  });
});
