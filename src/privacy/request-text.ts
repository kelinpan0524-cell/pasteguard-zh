// Bound memory use for endpoints that accept a raw body. Decode the exact UTF-8
// without trimming so approval fingerprints cannot match different inputs.
export async function readRequestText(request: Request, maxBytes: number): Promise<string> {
  if (!request.body || Number(request.headers.get("content-length")) > maxBytes) {
    throw new Error("Invalid request size");
  }

  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let size = 0;
  let text = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      size += value.byteLength;
      if (size > maxBytes) throw new Error("Invalid request size");
      text += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    void reader.cancel().catch(() => console.warn("Request stream cancellation failed"));
    throw error;
  } finally {
    reader.releaseLock();
  }
}
