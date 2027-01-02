export interface SSELine {
  text: string;
  ending: string;
}

export interface SSEFrame {
  lines: string[];
  headers: string[];
  dataLines: string[];
  data: string | undefined;
  rawLines: SSELine[];
  separator: string;
  terminatedByBlankLine: boolean;
  isDoneSentinel: boolean;
}

export interface SSEFrameParserOptions {
  /**
   * Dispatch a single-line `data: [DONE]` frame immediately upon seeing its line ending,
   * without waiting for a trailing blank line (used by OpenAI Chat Completions and Responses).
   */
  earlyDoneSentinel?: boolean;
  /**
   * Dispatch an accumulated event immediately once its joined `data:` payload forms a
   * complete JSON value, preserving incremental streaming for legacy single-LF upstreams
   * (used by OpenAI Chat Completions).
   */
  flushCompleteJson?: boolean;
  /**
   * Called when a trailing LF arrives in a subsequent chunk to complete a split CRLF
   * blank-line separator whose CR already triggered frame dispatch.
   */
  onSeparatorLF?: (frame: SSEFrame) => void;
}

export function isSSEDataLine(line: string): boolean {
  return line === "data" || line.startsWith("data:");
}

export function extractSSEDataValue(line: string): string {
  return line.slice(line.startsWith("data: ") ? 6 : 5);
}

export function formatRawSSEFrame(frame: SSEFrame): string {
  let output = "";
  for (const line of frame.rawLines) {
    output += line.text + line.ending;
  }
  return output + frame.separator;
}

export function replaceSSEFrameData(frame: SSEFrame, newData: string): string {
  let output = "";
  let inserted = false;
  let firstDataIndex = -1;
  let lastDataEnding = "";

  for (let index = 0; index < frame.rawLines.length; index++) {
    if (isSSEDataLine(frame.rawLines[index].text)) {
      if (firstDataIndex === -1) firstDataIndex = index;
      lastDataEnding = frame.rawLines[index].ending;
    }
  }

  const hasTrailingNonData =
    firstDataIndex !== -1 &&
    frame.rawLines.slice(firstDataIndex + 1).some((line) => !isSSEDataLine(line.text));

  for (const line of frame.rawLines) {
    if (isSSEDataLine(line.text)) {
      if (!inserted) {
        const innerEnding = line.ending || "\n";
        const finalEnding = hasTrailingNonData
          ? innerEnding
          : lastDataEnding || (frame.separator ? innerEnding : "");
        const parts = newData.split("\n");
        for (let index = 0; index < parts.length; index++) {
          const ending = index < parts.length - 1 ? innerEnding : finalEnding;
          output += `data: ${parts[index]}${ending}`;
        }
        inserted = true;
      }
    } else {
      output += line.text + line.ending;
    }
  }

  return output + frame.separator;
}

export type SSEFrameHandler = (frame: SSEFrame) => void;

export class SSEFrameParser {
  private lineBuffer = "";
  private previousEndedWithCR = false;
  private stopped = false;
  private rawLines: SSELine[] = [];
  private dataLines: string[] = [];
  private lastDispatchedCRFrame: SSEFrame | undefined;
  private readonly earlyDoneSentinel: boolean;
  private readonly flushCompleteJson: boolean;
  private readonly onSeparatorLF: ((frame: SSEFrame) => void) | undefined;

  constructor(options: SSEFrameParserOptions = {}) {
    this.earlyDoneSentinel = options.earlyDoneSentinel ?? false;
    this.flushCompleteJson = options.flushCompleteJson ?? false;
    this.onSeparatorLF = options.onSeparatorLF;
  }

  stop(): void {
    this.stopped = true;
    this.lineBuffer = "";
    this.previousEndedWithCR = false;
    this.rawLines = [];
    this.dataLines = [];
    this.lastDispatchedCRFrame = undefined;
  }

  push(chunk: string, onFrame: SSEFrameHandler): void {
    if (!chunk || this.stopped) return;

    let input = chunk;
    if (this.previousEndedWithCR && input.startsWith("\n")) {
      // Dispatch CR immediately; a following LF belongs to the same CRLF line ending.
      const lastLine = this.rawLines.at(-1);
      if (lastLine && lastLine.ending === "\r") {
        lastLine.ending = "\r\n";
      } else if (this.lastDispatchedCRFrame) {
        const frame = this.lastDispatchedCRFrame;
        frame.separator = "\r\n";
        this.lastDispatchedCRFrame = undefined;
        this.onSeparatorLF?.(frame);
      }
      input = input.slice(1);
    } else {
      this.lastDispatchedCRFrame = undefined;
    }
    this.previousEndedWithCR = input.endsWith("\r");
    if (!input) return;

    this.lineBuffer += input;
    const lineEnd = /\r\n|[\r\n]/g;
    let lastIndex = 0;
    let match = lineEnd.exec(this.lineBuffer);

    while (match !== null) {
      const text = this.lineBuffer.slice(lastIndex, match.index);
      const ending = match[0];
      lastIndex = match.index + ending.length;

      this.handleLine(text, ending, onFrame);
      if (this.stopped) return;
      match = lineEnd.exec(this.lineBuffer);
    }

    this.lineBuffer = this.lineBuffer.slice(lastIndex);
  }

  finish(onFrame: SSEFrameHandler): void {
    if (this.stopped) return;
    this.previousEndedWithCR = false;
    this.lastDispatchedCRFrame = undefined;
    if (this.lineBuffer) {
      const tail = this.lineBuffer;
      this.lineBuffer = "";
      this.handleLine(tail, "", onFrame);
      if (this.stopped) return;
    }

    if (this.rawLines.length > 0) {
      this.dispatch(onFrame, "", false, false);
    }
  }

  private handleLine(text: string, ending: string, onFrame: SSEFrameHandler): void {
    if (text === "") {
      this.dispatch(onFrame, ending, true, false);
      return;
    }

    if (isSSEDataLine(text)) {
      const value = extractSSEDataValue(text);
      if (this.earlyDoneSentinel && value === "[DONE]") {
        // Legacy line-delimited upstreams may send `data: {...}\ndata: [DONE]\n` without a blank line.
        // Dispatch any accumulated data frame first so `[DONE]` is not glued onto it.
        if (this.dataLines.length > 0) {
          this.dispatch(onFrame, "", false, false);
          if (this.stopped) return;
        }
        this.rawLines.push({ text, ending });
        this.dataLines.push(value);
        this.dispatch(onFrame, "", false, true);
        return;
      }
      this.rawLines.push({ text, ending });
      this.dataLines.push(value);
      if (this.flushCompleteJson) {
        const joined = this.dataLines.join("\n").trim();
        if (joined) {
          try {
            JSON.parse(joined);
            this.dispatch(onFrame, "", false, false);
          } catch {
            // Incomplete folded JSON payload; keep buffering until the event completes.
          }
        }
      }
      return;
    }

    this.rawLines.push({ text, ending });
  }

  private dispatch(
    onFrame: SSEFrameHandler,
    separator: string,
    terminatedByBlankLine: boolean,
    isDoneSentinel: boolean,
  ): void {
    const rawLines = this.rawLines;
    const dataLines = this.dataLines;
    this.rawLines = [];
    this.dataLines = [];

    const lines = rawLines.map((line) => line.text);
    const headers = lines.filter((line) => !isSSEDataLine(line));
    const data = dataLines.length > 0 ? dataLines.join("\n") : undefined;

    const frame: SSEFrame = {
      lines,
      headers,
      dataLines,
      data,
      rawLines,
      separator,
      terminatedByBlankLine,
      isDoneSentinel,
    };
    this.lastDispatchedCRFrame = terminatedByBlankLine && separator === "\r" ? frame : undefined;
    onFrame(frame);
  }
}
