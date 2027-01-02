import { describe, expect, test } from "bun:test";
import {
  extractSSEDataValue,
  formatRawSSEFrame,
  isSSEDataLine,
  replaceSSEFrameData,
  type SSEFrame,
  SSEFrameParser,
} from "./frame-parser";

function collectFrames(chunks: string[], earlyDoneSentinel = false): SSEFrame[] {
  const parser = new SSEFrameParser({ earlyDoneSentinel });
  const frames: SSEFrame[] = [];

  for (const chunk of chunks) {
    parser.push(chunk, (frame) => {
      frames.push(frame);
      if (frame.isDoneSentinel) {
        parser.stop();
      }
    });
  }

  parser.finish((frame) => {
    frames.push(frame);
  });

  return frames;
}

describe("SSEFrameParser", () => {
  test("recognizes SSE data lines and strips at most one leading space", () => {
    expect(isSSEDataLine("data")).toBe(true);
    expect(isSSEDataLine("data:")).toBe(true);
    expect(isSSEDataLine("data: hello")).toBe(true);
    expect(isSSEDataLine("data2: hello")).toBe(false);

    expect(extractSSEDataValue("data")).toBe("");
    expect(extractSSEDataValue("data:")).toBe("");
    expect(extractSSEDataValue("data: ")).toBe("");
    expect(extractSSEDataValue("data:  two")).toBe(" two");
    expect(extractSSEDataValue("data:one")).toBe("one");
  });

  test("joins multiple data lines per event and preserves headers and comments", () => {
    const frames = collectFrames(['event: update\n: comment\ndata: {\ndata: "a": 1\ndata:}\n\n']);

    expect(frames).toHaveLength(1);
    expect(frames[0].headers).toEqual(["event: update", ": comment"]);
    expect(frames[0].dataLines).toEqual(["{", '"a": 1', "}"]);
    expect(frames[0].data).toBe('{\n"a": 1\n}');
    expect(frames[0].terminatedByBlankLine).toBe(true);
    expect(formatRawSSEFrame(frames[0])).toBe(
      'event: update\n: comment\ndata: {\ndata: "a": 1\ndata:}\n\n',
    );
  });

  test("dispatches on bare CR CR immediately and counts split CRLF once", () => {
    const parser = new SSEFrameParser();
    const emitted: SSEFrame[] = [];

    // Split CRLF across chunks for first event
    for (const chunk of ["event: a\r", "\ndata: 1\r", "\n\r", "\n"]) {
      parser.push(chunk, (frame) => {
        emitted.push(frame);
        return undefined;
      });
    }
    expect(emitted).toHaveLength(1);
    expect(emitted[0].headers).toEqual(["event: a"]);
    expect(emitted[0].data).toBe("1");
    expect(emitted[0].terminatedByBlankLine).toBe(true);

    // Bare CR CR dispatches before finish()
    parser.push("event: b\rdata: 2\r\r", (frame) => {
      emitted.push(frame);
      return undefined;
    });
    expect(emitted).toHaveLength(2);
    expect(emitted[1].headers).toEqual(["event: b"]);
    expect(emitted[1].data).toBe("2");

    // finish() produces no spurious extra empty frame
    parser.finish((frame) => {
      emitted.push(frame);
      return undefined;
    });
    expect(emitted).toHaveLength(2);
  });

  test("dispatches early [DONE] sentinel immediately and stops processing trailing data", () => {
    const frames = collectFrames(['data: [DONE]\ndata: ignored\n\ndata: {"late":true}\n\n'], true);

    expect(frames).toHaveLength(1);
    expect(frames[0].isDoneSentinel).toBe(true);
    expect(frames[0].data).toBe("[DONE]");
  });

  test("flushes preceding data frame before early [DONE] when no blank line separates them", () => {
    const frames = collectFrames(['data: {"ok":true}\ndata: [DONE]\n'], true);

    expect(frames).toHaveLength(2);
    expect(frames[0].data).toBe('{"ok":true}');
    expect(frames[0].isDoneSentinel).toBe(false);
    expect(frames[0].terminatedByBlankLine).toBe(false);
    expect(frames[1].data).toBe("[DONE]");
    expect(frames[1].isDoneSentinel).toBe(true);
  });

  test("preserves trailing non-data line separation when replacing folded EOF frame data", () => {
    const [frame] = collectFrames(['data: {"a":\nid: 7\ndata: 1}']);
    expect(replaceSSEFrameData(frame, '{"a":2}')).toBe('data: {"a":2}\nid: 7\n');
  });

  test("replaces single-line and multi-line data while preserving CRLF and EOF endings", () => {
    const [crlfFrame] = collectFrames([
      'event: content_block_delta\r\ndata: {"a":\r\ndata: 1}\r\n\r\n',
    ]);
    expect(replaceSSEFrameData(crlfFrame, '{"a":\n2}')).toBe(
      'event: content_block_delta\r\ndata: {"a":\r\ndata: 2}\r\n\r\n',
    );

    const [eofFrame] = collectFrames(['event: content_block_delta\ndata: {"a":1}']);
    expect(eofFrame.terminatedByBlankLine).toBe(false);
    expect(replaceSSEFrameData(eofFrame, '{"a":2}')).toBe(
      'event: content_block_delta\ndata: {"a":2}',
    );
  });
});
