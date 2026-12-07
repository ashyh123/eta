import { describe, expect, it } from "vitest";
import {
  decodeFrame,
  decodeHeader,
  encodeFrame,
  encodeHeader,
  FrameAssembler,
  getHeader,
  setHeader,
} from "../src/channels/feishu-pbbp2";

describe("feishu-pbbp2 codec", () => {
  it("round-trips Header with UTF-8 strings", () => {
    const encoded = encodeHeader({ key: "type", value: "飞书event" });
    expect(decodeHeader(encoded)).toEqual({ key: "type", value: "飞书event" });
  });

  it("round-trips Frame with all fields including bigint and negative int32", () => {
    const payload = new TextEncoder().encode('{"hello":"world"}');
    const frame = {
      SeqID: 9007199254740995n,
      LogID: 1234567890123456789n,
      service: -42,
      method: 1,
      headers: [
        { key: "type", value: "event" },
        { key: "message_id", value: "msg_1" },
      ],
      payload_encoding: "utf-8",
      payload_type: "json",
      payload,
      LogIDNew: "log-new-123",
    };
    const decoded = decodeFrame(encodeFrame(frame));
    expect(decoded.SeqID).toBe(frame.SeqID);
    expect(decoded.LogID).toBe(frame.LogID);
    expect(decoded.service).toBe(-42);
    expect(decoded.method).toBe(1);
    expect(decoded.headers).toEqual(frame.headers);
    expect(decoded.payload_encoding).toBe("utf-8");
    expect(decoded.payload_type).toBe("json");
    expect(decoded.payload).toEqual(payload);
    expect(decoded.LogIDNew).toBe("log-new-123");
  });

  it("decodes empty frame to proto3 defaults", () => {
    const encoded = encodeFrame({
      SeqID: 0n,
      LogID: 0n,
      service: 0,
      method: 0,
      headers: [],
    });
    expect(encoded.byteLength).toBe(0);
    const decoded = decodeFrame(encoded);
    expect(decoded).toEqual({
      SeqID: 0n,
      LogID: 0n,
      service: 0,
      method: 0,
      headers: [],
    });
  });

  it("skips unknown fields of various wire types", () => {
    // Field 99 varint (1), field 98 fixed64, field 97 fixed32, then field 3 service = 7
    const bytes = new Uint8Array([
      (99 << 3) | 0,
      1,
      (98 << 3) | 1,
      1,
      2,
      3,
      4,
      5,
      6,
      7,
      8,
      (97 << 3) | 5,
      1,
      2,
      3,
      4,
      (3 << 3) | 0,
      7,
    ]);
    const decoded = decodeFrame(bytes);
    expect(decoded.service).toBe(7);
  });

  it("throws on truncated or malformed protobuf streams", () => {
    expect(() => decodeFrame(new Uint8Array([0x08, 0x80]))).toThrow();
    expect(() =>
      decodeFrame(new Uint8Array([0x42, 0x05, 0x01, 0x02])),
    ).toThrow();
    expect(() => decodeFrame(new Uint8Array([0x0b]))).toThrow();
    expect(() => decodeFrame(new Uint8Array([0x00]))).toThrow();
  });

  it("gets and sets headers", () => {
    const frame = {
      SeqID: 1n,
      LogID: 1n,
      service: 1,
      method: 1,
      headers: [{ key: "type", value: "event" }],
    };
    expect(getHeader(frame, "type")).toBe("event");
    expect(getHeader(frame, "missing")).toBeUndefined();

    setHeader(frame, "type", "card");
    expect(getHeader(frame, "type")).toBe("card");

    setHeader(frame, "trace_id", "t1");
    expect(getHeader(frame, "trace_id")).toBe("t1");
    expect(frame.headers).toHaveLength(2);
  });
});

describe("frameAssembler", () => {
  it("returns payload immediately for single-frame messages", () => {
    const assembler = new FrameAssembler();
    const payload = new TextEncoder().encode("single");
    const result = assembler.feed({
      SeqID: 1n,
      LogID: 1n,
      service: 1,
      method: 1,
      headers: [{ key: "message_id", value: "m1" }],
      payload,
    });
    expect(result).toEqual(payload);
    expect(assembler.size).toBe(0);
  });

  it("reassembles out-of-order fragments and ignores duplicates", () => {
    const assembler = new FrameAssembler();
    const makePart = (seq: number, text: string) => ({
      SeqID: 1n,
      LogID: 1n,
      service: 1,
      method: 1,
      headers: [
        { key: "message_id", value: "m2" },
        { key: "sum", value: "3" },
        { key: "seq", value: String(seq) },
      ],
      payload: new TextEncoder().encode(text),
    });

    expect(assembler.feed(makePart(2, "ccc"))).toBeUndefined();
    expect(assembler.feed(makePart(0, "aaa"))).toBeUndefined();
    expect(assembler.feed(makePart(0, "aaa"))).toBeUndefined();
    const assembled = assembler.feed(makePart(1, "bbb"));
    expect(new TextDecoder().decode(assembled)).toBe("aaabbbccc");
    expect(assembler.size).toBe(0);
  });

  it("evicts expired incomplete assemblies via TTL", () => {
    let now = 1000;
    const assembler = new FrameAssembler({ ttlMs: 500, now: () => now });
    assembler.feed({
      SeqID: 1n,
      LogID: 1n,
      service: 1,
      method: 1,
      headers: [
        { key: "message_id", value: "stale" },
        { key: "sum", value: "2" },
        { key: "seq", value: "0" },
      ],
      payload: new Uint8Array([1]),
    });
    expect(assembler.size).toBe(1);
    now = 2000;
    assembler.cleanup();
    expect(assembler.size).toBe(0);
  });
});
