import assert from "node:assert/strict";

export const HARD_LINK = 4;
export const FILE_COPY = 5;

export function redirect(bytes, name, kind) {
  const data = Uint8Array.from(bytes);
  const vint = (at) => {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = data[at++];
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return [value, at];
    }
  };
  const wanted = new TextEncoder().encode(name);
  const holds = (start, end) => Buffer.from(data.subarray(start, end)).includes(wanted);
  for (let at = 8; at + 4 < data.length;) {
    const body = at + 4;
    const [size, afterSize] = vint(body);
    const end = afterSize + size;
    const [type, afterType] = vint(afterSize);
    let [flags, cursor] = vint(afterType);
    let extraSize = 0;
    let dataSize = 0;
    if (flags & 1) [extraSize, cursor] = vint(cursor);
    if (flags & 2) [dataSize, cursor] = vint(cursor);
    if (type === 2 && extraSize && holds(body, end)) {
      for (let record = end - extraSize; record < end;) {
        const [recordSize, recordStart] = vint(record);
        const [tag, payload] = vint(recordStart);
        if (tag === 5) data[payload] = kind;
        record = recordStart + recordSize;
      }
      new DataView(data.buffer).setUint32(at, crc32(data.subarray(body, end)), true);
    }
    if (type === 5) break;
    at = end + dataSize;
  }
  return data;
}

// A member name swapped for one of the same length the writer would refuse, its header CRC fixed.
export function renamed(bytes, placeholder, replacement) {
  const data = Uint8Array.from(bytes);
  const from = new TextEncoder().encode(placeholder);
  const to = new TextEncoder().encode(replacement);
  assert.equal(from.length, to.length);
  const found = Buffer.from(data).indexOf(from);
  data.set(to, found);
  // The header starts after its CRC; walk back to the one holding the name.
  for (let at = 8; at < found;) {
    const body = at + 4;
    let size = 0;
    let cursor = body;
    for (let shift = 0; ; shift += 7) {
      const byte = data[cursor++];
      size += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) break;
    }
    const end = cursor + size;
    if (found < end) {
      new DataView(data.buffer).setUint32(at, crc32(data.subarray(body, end)), true);
      return data;
    }
    let dataSize = 0;
    let flagsAt = cursor;
    while (data[flagsAt++] & 0x80);
    let flags = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = data[flagsAt++];
      flags += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) break;
    }
    if (flags & 1) while (data[flagsAt++] & 0x80);
    if (flags & 2) {
      for (let shift = 0; ; shift += 7) {
        const byte = data[flagsAt++];
        dataSize += (byte & 0x7f) * 2 ** shift;
        if (!(byte & 0x80)) break;
      }
    }
    at = end + dataSize;
  }
  throw new Error("name is not inside a block header");
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}
