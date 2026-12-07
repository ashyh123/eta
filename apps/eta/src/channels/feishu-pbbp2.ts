/**
 * Zero-dependency Protobuf binary encoder/decoder for Feishu's `pbbp2` WebSocket framing
 * (`pbbp2.Header` and `pbbp2.Frame`), plus `FrameAssembler` for multi-fragment messages.
 */

export interface Pbbp2Header {
  key: string;
  value: string;
}

export interface Pbbp2Frame {
  SeqID: bigint;
  LogID: bigint;
  service: number;
  method: number;
  headers: Pbbp2Header[];
  payload_encoding?: string | undefined;
  payload_type?: string | undefined;
  payload?: Uint8Array | undefined;
  LogIDNew?: string | undefined;
}

const WIRE_VARINT = 0;
const WIRE_FIXED64 = 1;
const WIRE_BYTES = 2;
const WIRE_FIXED32 = 5;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

class ByteWriter {
  private buf: Uint8Array;
  private len = 0;

  constructor(initialCapacity = 128) {
    this.buf = new Uint8Array(initialCapacity);
  }

  private ensure(extra: number): void {
    const needed = this.len + extra;
    if (needed <= this.buf.byteLength) return;
    let nextCap = this.buf.byteLength * 2;
    while (nextCap < needed) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
  }

  writeByte(b: number): void {
    this.ensure(1);
    this.buf[this.len++] = b & 0xff;
  }

  writeBytes(bytes: Uint8Array): void {
    if (bytes.byteLength === 0) return;
    this.ensure(bytes.byteLength);
    this.buf.set(bytes, this.len);
    this.len += bytes.byteLength;
  }

  writeVarintBig(value: bigint): void {
    let v = BigInt.asUintN(64, value);
    while (v >= 0x80n) {
      this.writeByte(Number(v & 0x7fn) | 0x80);
      v >>= 7n;
    }
    this.writeByte(Number(v));
  }

  writeVarint(value: number): void {
    if (value < 0) {
      this.writeVarintBig(BigInt(value));
      return;
    }
    let v = value >>> 0;
    while (v >= 0x80) {
      this.writeByte((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    this.writeByte(v);
  }

  writeTag(fieldNumber: number, wireType: number): void {
    this.writeVarint((fieldNumber << 3) | wireType);
  }

  writeLengthDelimited(bytes: Uint8Array): void {
    this.writeVarint(bytes.byteLength);
    this.writeBytes(bytes);
  }

  writeString(fieldNumber: number, value: string): void {
    const bytes = encoder.encode(value);
    this.writeTag(fieldNumber, WIRE_BYTES);
    this.writeLengthDelimited(bytes);
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.len);
  }
}

class ByteReader {
  private readonly buf: Uint8Array;
  private pos = 0;

  constructor(buf: Uint8Array) {
    this.buf = buf;
  }

  get eof(): boolean {
    return this.pos >= this.buf.byteLength;
  }

  readVarintBig(): bigint {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      if (this.pos >= this.buf.byteLength) {
        throw new Error(
          "Unexpected end of protobuf stream while reading varint",
        );
      }
      const byte = this.buf[this.pos++]!;
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        return result;
      }
      shift += 7n;
    }
    throw new Error("Protobuf varint exceeds 10 bytes");
  }

  readVarintNumber(): number {
    const v = this.readVarintBig();
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("Protobuf varint exceeds safe integer range");
    }
    return Number(v);
  }

  readInt32(): number {
    return Number(BigInt.asIntN(32, this.readVarintBig()));
  }

  readBytes(): Uint8Array {
    const length = this.readVarintNumber();
    if (length < 0 || this.pos + length > this.buf.byteLength) {
      throw new Error(
        `Protobuf length-delimited field out of bounds (length ${length})`,
      );
    }
    const slice = this.buf.subarray(this.pos, this.pos + length);
    this.pos += length;
    return slice;
  }

  readString(): string {
    return decoder.decode(this.readBytes());
  }

  skipField(wireType: number): void {
    switch (wireType) {
      case WIRE_VARINT:
        this.readVarintBig();
        return;
      case WIRE_FIXED64:
        if (this.pos + 8 > this.buf.byteLength) {
          throw new Error("Unexpected end of protobuf stream skipping fixed64");
        }
        this.pos += 8;
        return;
      case WIRE_BYTES: {
        const length = this.readVarintNumber();
        if (length < 0 || this.pos + length > this.buf.byteLength) {
          throw new Error("Protobuf length-delimited skip out of bounds");
        }
        this.pos += length;
        return;
      }
      case WIRE_FIXED32:
        if (this.pos + 4 > this.buf.byteLength) {
          throw new Error("Unexpected end of protobuf stream skipping fixed32");
        }
        this.pos += 4;
        return;
      default:
        throw new Error(`Unsupported protobuf wire type: ${wireType}`);
    }
  }
}

export function encodeHeader(header: Pbbp2Header): Uint8Array {
  const writer = new ByteWriter(32);
  if (header.key !== "") {
    writer.writeString(1, header.key);
  }
  if (header.value !== "") {
    writer.writeString(2, header.value);
  }
  return writer.finish();
}

export function decodeHeader(bytes: Uint8Array): Pbbp2Header {
  const reader = new ByteReader(bytes);
  let key = "";
  let value = "";
  while (!reader.eof) {
    const tag = reader.readVarintNumber();
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x7;
    if (fieldNumber === 0) {
      throw new Error("Invalid protobuf field number 0 in Header");
    }
    if (fieldNumber === 1 && wireType === WIRE_BYTES) {
      key = reader.readString();
    } else if (fieldNumber === 2 && wireType === WIRE_BYTES) {
      value = reader.readString();
    } else {
      reader.skipField(wireType);
    }
  }
  return { key, value };
}

export function encodeFrame(frame: Pbbp2Frame): Uint8Array {
  const writer = new ByteWriter(128);
  if (frame.SeqID !== 0n) {
    writer.writeTag(1, WIRE_VARINT);
    writer.writeVarintBig(frame.SeqID);
  }
  if (frame.LogID !== 0n) {
    writer.writeTag(2, WIRE_VARINT);
    writer.writeVarintBig(frame.LogID);
  }
  if (frame.service !== 0) {
    writer.writeTag(3, WIRE_VARINT);
    writer.writeVarintBig(BigInt(frame.service));
  }
  if (frame.method !== 0) {
    writer.writeTag(4, WIRE_VARINT);
    writer.writeVarintBig(BigInt(frame.method));
  }
  for (const header of frame.headers) {
    writer.writeTag(5, WIRE_BYTES);
    writer.writeLengthDelimited(encodeHeader(header));
  }
  if (frame.payload_encoding !== undefined && frame.payload_encoding !== "") {
    writer.writeString(6, frame.payload_encoding);
  }
  if (frame.payload_type !== undefined && frame.payload_type !== "") {
    writer.writeString(7, frame.payload_type);
  }
  if (frame.payload !== undefined && frame.payload.byteLength > 0) {
    writer.writeTag(8, WIRE_BYTES);
    writer.writeLengthDelimited(frame.payload);
  }
  if (frame.LogIDNew !== undefined && frame.LogIDNew !== "") {
    writer.writeString(9, frame.LogIDNew);
  }
  return writer.finish();
}

export function decodeFrame(bytes: Uint8Array): Pbbp2Frame {
  const reader = new ByteReader(bytes);
  const frame: Pbbp2Frame = {
    SeqID: 0n,
    LogID: 0n,
    service: 0,
    method: 0,
    headers: [],
  };
  while (!reader.eof) {
    const tag = reader.readVarintNumber();
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x7;
    if (fieldNumber === 0) {
      throw new Error("Invalid protobuf field number 0 in Frame");
    }
    switch (fieldNumber) {
      case 1:
        if (wireType !== WIRE_VARINT) {
          reader.skipField(wireType);
          break;
        }
        frame.SeqID = reader.readVarintBig();
        break;
      case 2:
        if (wireType !== WIRE_VARINT) {
          reader.skipField(wireType);
          break;
        }
        frame.LogID = reader.readVarintBig();
        break;
      case 3:
        if (wireType !== WIRE_VARINT) {
          reader.skipField(wireType);
          break;
        }
        frame.service = reader.readInt32();
        break;
      case 4:
        if (wireType !== WIRE_VARINT) {
          reader.skipField(wireType);
          break;
        }
        frame.method = reader.readInt32();
        break;
      case 5:
        if (wireType !== WIRE_BYTES) {
          reader.skipField(wireType);
          break;
        }
        frame.headers.push(decodeHeader(reader.readBytes()));
        break;
      case 6:
        if (wireType !== WIRE_BYTES) {
          reader.skipField(wireType);
          break;
        }
        frame.payload_encoding = reader.readString();
        break;
      case 7:
        if (wireType !== WIRE_BYTES) {
          reader.skipField(wireType);
          break;
        }
        frame.payload_type = reader.readString();
        break;
      case 8:
        if (wireType !== WIRE_BYTES) {
          reader.skipField(wireType);
          break;
        }
        frame.payload = new Uint8Array(reader.readBytes());
        break;
      case 9:
        if (wireType !== WIRE_BYTES) {
          reader.skipField(wireType);
          break;
        }
        frame.LogIDNew = reader.readString();
        break;
      default:
        reader.skipField(wireType);
        break;
    }
  }
  return frame;
}

export function getHeader(frame: Pbbp2Frame, key: string): string | undefined {
  for (const header of frame.headers) {
    if (header.key === key) return header.value;
  }
  return undefined;
}

export function setHeader(frame: Pbbp2Frame, key: string, value: string): void {
  for (const header of frame.headers) {
    if (header.key === key) {
      header.value = value;
      return;
    }
  }
  frame.headers.push({ key, value });
}

interface PendingAssembly {
  sum: number;
  parts: (Uint8Array | undefined)[];
  received: number;
  updatedAt: number;
}

export interface FrameAssemblerOptions {
  ttlMs?: number | undefined;
  maxPending?: number | undefined;
  now?: (() => number) | undefined;
}

const DEFAULT_TTL_MS = 60_000;
const DEFAULT_MAX_PENDING = 1000;

/**
 * Reassembles multi-fragment `pbbp2.Frame` payloads keyed by `message_id`,
 * `sum`, and `seq` headers, with TTL eviction for incomplete messages.
 */
export class FrameAssembler {
  private readonly pending = new Map<string, PendingAssembly>();
  private readonly ttlMs: number;
  private readonly maxPending: number;
  private readonly now: () => number;

  constructor(options: FrameAssemblerOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.maxPending = options.maxPending ?? DEFAULT_MAX_PENDING;
    this.now = options.now ?? Date.now;
  }

  get size(): number {
    return this.pending.size;
  }

  cleanup(): void {
    const cutoff = this.now() - this.ttlMs;
    for (const [id, entry] of this.pending) {
      if (entry.updatedAt < cutoff) {
        this.pending.delete(id);
      }
    }
  }

  feed(frame: Pbbp2Frame): Uint8Array | undefined {
    this.cleanup();
    const payload = frame.payload ?? new Uint8Array(0);
    const sumRaw = getHeader(frame, "sum");
    const seqRaw = getHeader(frame, "seq");
    const messageId = getHeader(frame, "message_id");

    if (sumRaw === undefined || messageId === undefined) {
      return payload;
    }
    const sum = Number(sumRaw);
    if (!Number.isInteger(sum) || sum <= 1) {
      return payload;
    }
    if (seqRaw === undefined) {
      return undefined;
    }
    const seq = Number(seqRaw);
    if (!Number.isInteger(seq) || seq < 0 || seq >= sum) {
      return undefined;
    }

    let entry = this.pending.get(messageId);
    if (entry === undefined || entry.sum !== sum) {
      if (entry === undefined && this.pending.size >= this.maxPending) {
        const oldestKey = this.pending.keys().next().value;
        if (oldestKey !== undefined) {
          this.pending.delete(oldestKey);
        }
      }
      entry = {
        sum,
        parts: Array.from<Uint8Array | undefined>({ length: sum }),
        received: 0,
        updatedAt: this.now(),
      };
      this.pending.set(messageId, entry);
    }

    if (entry.parts[seq] === undefined) {
      entry.received++;
    }
    entry.parts[seq] = payload;
    entry.updatedAt = this.now();

    if (entry.received < entry.sum) {
      return undefined;
    }

    this.pending.delete(messageId);
    let totalBytes = 0;
    for (const part of entry.parts) {
      totalBytes += part?.byteLength ?? 0;
    }
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const part of entry.parts) {
      if (part !== undefined) {
        combined.set(part, offset);
        offset += part.byteLength;
      }
    }
    return combined;
  }
}
