// Encoder & decoder ASN.1 DER minimal buatan sendiri (tanpa library pihak ketiga).
// Dipakai untuk membangun dan memverifikasi sertifikat X.509 v3 serta struktur
// CMS/PKCS#7 SignedData (RFC 5652) yang disematkan pada tanda tangan digital PDF.

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(buf.length), buf]);
}

function seq(...items) {
  return tlv(0x30, items);
}

function set(...items) {
  return tlv(0x31, items);
}

// DER mewajibkan elemen SET OF diurutkan secara leksikografis (penting untuk
// signedAttrs CMS agar tanda tangan valid di semua pembaca PDF pihak ketiga).
function setSorted(...items) {
  const sorted = [...items].sort(Buffer.compare);
  return tlv(0x31, sorted);
}

function int(value) {
  let buf;
  if (Buffer.isBuffer(value)) {
    buf = Buffer.from(value);
  } else if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    if (value === 0) return tlv(0x02, Buffer.from([0x00]));
    const bytes = [];
    let n = value;
    while (n > 0) {
      bytes.unshift(n & 0xff);
      n = Math.floor(n / 256);
    }
    buf = Buffer.from(bytes);
  } else {
    throw new Error('ASN.1 INTEGER hanya mendukung Buffer atau integer non-negatif');
  }

  // Hapus leading zero berlebih, lalu tambahkan 0x00 jika MSB = 1 (agar tetap positif)
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0x00) start++;
  buf = buf.subarray(start);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return tlv(0x02, buf);
}

function bitString(buf, unusedBits = 0) {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function octetString(buf) {
  return tlv(0x04, buf);
}

function nullVal() {
  return Buffer.from([0x05, 0x00]);
}

function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  if (parts.length < 2 || parts.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new Error(`OID tidak valid: ${dotted}`);
  }
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let n = parts[i];
    if (n === 0) {
      out.push(0);
      continue;
    }
    const enc = [];
    while (n > 0) {
      enc.unshift(n & 0x7f);
      n >>>= 7;
    }
    for (let j = 0; j < enc.length - 1; j++) enc[j] |= 0x80;
    out.push(...enc);
  }
  return tlv(0x06, Buffer.from(out));
}

function utf8String(str) {
  return tlv(0x0c, Buffer.from(str, 'utf8'));
}

function printableString(str) {
  return tlv(0x13, Buffer.from(str, 'ascii'));
}

function utcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return tlv(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function contextExplicit(num, ...items) {
  return tlv(0xa0 | num, items);
}

function contextImplicit(num, content, constructed = true) {
  return tlv((constructed ? 0xa0 : 0x80) | num, content);
}

// ---------- Decoder DER ----------

function decodeDer(buf, offset = 0) {
  if (offset >= buf.length) throw new Error('DER terpotong (offset di luar batas)');
  const tag = buf[offset];
  const constructed = Boolean(tag & 0x20);
  let pos = offset + 1;
  if (pos >= buf.length) throw new Error('DER terpotong pada panjang');

  let len = buf[pos++];
  if (len & 0x80) {
    const numBytes = len & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > buf.length) {
      throw new Error('Panjang DER tidak valid atau indefinite length tidak didukung');
    }
    len = 0;
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | buf[pos++];
    }
  }

  const end = pos + len;
  if (end > buf.length) throw new Error('Isi DER melebihi ukuran buffer');

  const value = buf.subarray(pos, end);
  const raw = buf.subarray(offset, end);
  let children = null;
  if (constructed) {
    children = [];
    let cursor = 0;
    while (cursor < value.length) {
      const child = decodeDer(value, cursor);
      children.push(child);
      cursor = child.nextOffset;
    }
  }

  return { tag, constructed, value, raw, nextOffset: end, children };
}

function decodeOid(buf) {
  if (!buf.length) throw new Error('OID kosong');
  const first = Math.floor(buf[0] / 40);
  const second = buf[0] % 40;
  const parts = [first, second];
  let acc = 0;
  for (let i = 1; i < buf.length; i++) {
    acc = (acc << 7) | (buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(acc);
      acc = 0;
    }
  }
  return parts.join('.');
}

function decodeUtcTime(buf) {
  const s = buf.toString('ascii');
  const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (!m) throw new Error(`UTCTime tidak valid: ${s}`);
  const yy = Number(m[1]);
  const year = yy >= 50 ? 1900 + yy : 2000 + yy;
  return new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])));
}

module.exports = {
  encodeLength,
  tlv,
  seq,
  set,
  setSorted,
  int,
  bitString,
  octetString,
  nullVal,
  oid,
  utf8String,
  printableString,
  utcTime,
  contextExplicit,
  contextImplicit,
  decodeDer,
  decodeOid,
  decodeUtcTime,
};
