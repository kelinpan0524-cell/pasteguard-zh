import type { MaskingConfig } from "../config";
import type { PlaceholderContext } from "./context";
import { createRestoreFormatter } from "./restore-policy";
import { flushMaskingBuffer, unmaskStreamChunk } from "./service";

export interface StreamRestorerOptions {
  piiContext?: PlaceholderContext;
  secretsContext?: PlaceholderContext;
  config: MaskingConfig;
  formatValue?: (original: string) => string;
}

export class StreamRestorer {
  private piiBuffer = "";
  private secretsBuffer = "";
  private readonly formatValue: ((original: string) => string) | undefined;

  constructor(private readonly options: StreamRestorerOptions) {
    this.formatValue = options.formatValue ?? createRestoreFormatter(options.config);
  }

  restoreChunk(text: string): string {
    let processedText = text;

    if (this.options.piiContext) {
      const { output, remainingBuffer } = unmaskStreamChunk(
        this.piiBuffer,
        processedText,
        this.options.piiContext,
        this.formatValue,
      );
      this.piiBuffer = remainingBuffer;
      processedText = output;
    }

    if (this.options.secretsContext && processedText) {
      const { output, remainingBuffer } = unmaskStreamChunk(
        this.secretsBuffer,
        processedText,
        this.options.secretsContext,
        this.formatValue,
      );
      this.secretsBuffer = remainingBuffer;
      processedText = output;
    }

    return processedText;
  }

  hasPending(): boolean {
    return Boolean(this.piiBuffer || this.secretsBuffer);
  }

  flush(): string {
    let pending = "";

    if (this.options.piiContext && this.piiBuffer) {
      pending = flushMaskingBuffer(this.piiBuffer, this.options.piiContext, this.formatValue);
      this.piiBuffer = "";
    }

    if (this.options.secretsContext) {
      // secretsBuffer precedes piiBuffer chronologically (pii -> secrets pipeline),
      // and any text flushed out of piiBuffer still needs to pass through secretsContext.
      const combined = this.secretsBuffer + pending;
      this.secretsBuffer = "";
      if (!combined) return "";
      return flushMaskingBuffer(combined, this.options.secretsContext, this.formatValue);
    }

    return pending;
  }
}
