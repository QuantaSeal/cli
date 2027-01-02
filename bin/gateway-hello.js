const MAX_HELLO = 65_536;
const HYBRID_GROUP = 0x11ec;
const TLS_1_3 = 0x0304;

/** A cursor over bytes that throws at the end instead of reading past it. */
function reader(bytes) {
  let at = 0;
  const take = (size) => {
    if (at + size > bytes.length) throw new RangeError('short');
    at += size;
    return bytes.subarray(at - size, at);
  };
  const number = (size) => take(size).readUIntBE(0, size);
  return { take, number, list: (size) => reader(take(number(size))), isDone: () => at >= bytes.length };
}

/** The handshake bytes of the first TLS records, or null when more must arrive. */
function helloOf(data) {
  const parts = [];
  let size = 0;
  for (let at = 0; ; ) {
    if (size >= 4) {
      const hello = Buffer.concat(parts);
      const length = 4 + hello.readUIntBE(1, 3);
      if (hello[0] !== 1 || length > MAX_HELLO) throw new Error('not a hello');
      if (size >= length) return hello.subarray(4, length);
    }
    if (data.length > at && data[at] !== 22) throw new Error('not TLS');
    if (data.length < at + 5) return null;
    const end = at + 5 + data.readUInt16BE(at + 3);
    if (data.length < end) return null;
    parts.push(data.subarray(at + 5, end));
    size += end - at - 5;
    at = end;
  }
}

function numbers(list) {
  const found = [];
  while (!list.isDone()) found.push(list.number(2));
  return found;
}

/**
 * Whether the visitor offers TLS 1.3 with the hybrid key exchange X25519MLKEM768.
 * Returns null when more bytes are needed and throws when this is no TLS hello.
 */
function offersHybrid(data) {
  const hello = helloOf(data);
  if (!hello) return null;
  const body = reader(hello);
  body.take(34);
  body.list(1);
  body.list(2);
  body.list(1);
  if (body.isDone()) return false;
  const extensions = body.list(2);
  let groups = [];
  let versions = [];
  while (!extensions.isDone()) {
    const kind = extensions.number(2);
    const content = extensions.list(2);
    if (kind === 10) groups = numbers(content.list(2));
    if (kind === 43) versions = numbers(content.list(1));
  }
  return groups.includes(HYBRID_GROUP) && versions.includes(TLS_1_3);
}

module.exports = { MAX_HELLO, offersHybrid };
