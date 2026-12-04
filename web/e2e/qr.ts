// A small QR code decoder for the E2E tests: it reads the enrollment-link QR
// the admin UI draws (src/pages/admin/Qr.tsx) back into text, so a test can
// check the code carries the same link as the page. It handles only what a
// perfectly rendered lean-qr symbol needs: versions 1–10, numeric,
// alphanumeric and byte segments, and no Reed–Solomon error correction (the
// EC codewords are skipped). Section numbers refer to ISO/IEC 18004:2015.

type Level = "L" | "M" | "Q" | "H";

// 7.9.1, Table 12: EC level indicator bits in the format information.
const levelBits: Record<Level, number> = { L: 1, M: 0, Q: 3, H: 2 };

// 7.5.1, Table 9, versions 1–10: EC codewords per block, number of blocks.
const ecPerBlock: Record<Level, number[]> = {
  L: [7, 10, 15, 20, 26, 18, 20, 24, 30, 18],
  M: [10, 16, 26, 18, 24, 16, 18, 22, 22, 26],
  Q: [13, 22, 18, 26, 18, 24, 18, 22, 20, 24],
  H: [17, 28, 22, 16, 22, 28, 26, 26, 24, 28],
};
const blockCount: Record<Level, number[]> = {
  L: [1, 1, 1, 1, 1, 2, 2, 2, 2, 4],
  M: [1, 1, 1, 2, 2, 4, 4, 4, 5, 5],
  Q: [1, 1, 2, 2, 4, 4, 6, 6, 8, 8],
  H: [1, 1, 2, 4, 4, 4, 5, 6, 8, 8],
};

// 6.3.6, Annex E Table E.1: alignment pattern centre rows/columns, v1–10.
const alignment: number[][] = [
  [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34],
  [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
];

// 7.8.2, Table 10: data mask conditions; i is the row, j the column.
const masks: ((i: number, j: number) => boolean)[] = [
  (i, j) => (i + j) % 2 === 0,
  (i) => i % 2 === 0,
  (_, j) => j % 3 === 0,
  (i, j) => (i + j) % 3 === 0,
  (i, j) => (Math.floor(i / 2) + Math.floor(j / 3)) % 2 === 0,
  (i, j) => ((i * j) % 2) + ((i * j) % 3) === 0,
  (i, j) => (((i * j) % 2) + ((i * j) % 3)) % 2 === 0,
  (i, j) => (((i + j) % 2) + ((i * j) % 3)) % 2 === 0,
];

const alnum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"; // 7.4.5, Table 5

// Annex C/D: value followed by its BCH remainder for generator polynomial gen.
function bch(value: number, gen: number): number {
  const deg = 31 - Math.clz32(gen);
  let r = value << deg;
  for (let i = 31 - Math.clz32(r); i >= deg; i--) if ((r >> i) & 1) r ^= gen << (i - deg);
  return (value << deg) | r;
}

// The 32 valid format words (7.9.1, Annex C), masked with 101010000010010.
const formats = new Map<number, { level: Level; mask: number }>();
for (const level of ["L", "M", "Q", "H"] as const) {
  for (let mask = 0; mask < 8; mask++) {
    formats.set(bch((levelBits[level] << 3) | mask, 0x537) ^ 0x5412, { level, mask });
  }
}

/** Decodes the SVG drawn by Qr.tsx: its viewBox and its path's d attribute. */
export function decodeQRPath(viewBox: string, d: string): string {
  const vb = viewBox.trim().split(/[\s,]+/).map(Number);
  const size = vb[2] ?? 0;
  if (vb.length !== 4 || vb[0] !== 0 || vb[1] !== 0 || vb[3] !== size || !Number.isInteger(size) || size <= 0) {
    throw new Error(`qr: unexpected viewBox "${viewBox}"`);
  }
  const grid = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const square = /M(\d+) (\d+)h1v1h-1z/y; // one dark module, as Qr.tsx draws it
  while (square.lastIndex < d.length) {
    const start = square.lastIndex;
    const m = square.exec(d);
    if (!m) throw new Error(`qr: unexpected path data at offset ${start}`);
    const row = grid[Number(m[2])];
    const x = Number(m[1]);
    if (!row || x >= size) throw new Error(`qr: module ${m[1]},${m[2]} outside the viewBox`);
    row[x] = true;
  }
  // The top-left finder's corner is the first dark module of the first dark
  // row; its offset is the quiet zone, which must be the same on all sides.
  const q = grid.findIndex((row) => row.includes(true));
  if (q < 0 || grid[q]?.indexOf(true) !== q) throw new Error("qr: no top-left finder pattern");
  const n = size - 2 * q;
  grid.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (dark && (x < q || y < q || x >= q + n || y >= q + n)) throw new Error("qr: dark module in the quiet zone");
    }),
  );
  return decodeQR(grid.slice(q, q + n).map((row) => row.slice(q, q + n)));
}

/** Decodes a module grid, grid[y][x], true = dark, without a quiet zone. */
export function decodeQR(modules: boolean[][]): string {
  const n = modules.length;
  if (modules.some((row) => row.length !== n)) throw new Error("qr: grid is not square");
  const version = (n - 17) / 4; // 6.3.1: 21×21 for version 1, +4 per version
  if (!Number.isInteger(version) || version < 1 || version > 40) throw new Error(`qr: bad size ${n}`);
  if (version > 10) throw new Error(`qr: version ${version} unsupported (max 10)`);
  const dark = (x: number, y: number) => modules[y]?.[x] === true;
  const word = (coords: [number, number][]) => coords.reduce((w, [x, y]) => (w << 1) | +dark(x, y), 0);

  // 6.3.3: the three finder patterns (dark unless on the ring 2 from centre).
  for (const [fx, fy] of [[0, 0], [n - 7, 0], [0, n - 7]] as const) {
    for (let y = 0; y < 7; y++) {
      for (let x = 0; x < 7; x++) {
        if (dark(fx + x, fy + y) !== (Math.max(Math.abs(x - 3), Math.abs(y - 3)) !== 2)) {
          throw new Error(`qr: bad finder pattern at ${fx},${fy}`);
        }
      }
    }
  }

  // 7.9.1, Figure 25: the two format copies, most significant bit first.
  const copy1: [number, number][] = [];
  const copy2: [number, number][] = [];
  for (let i = 0; i <= 5; i++) copy1.push([i, 8]);
  copy1.push([7, 8], [8, 8], [8, 7]);
  for (let i = 5; i >= 0; i--) copy1.push([8, i]);
  for (let i = 1; i <= 7; i++) copy2.push([8, n - i]);
  for (let i = 8; i >= 1; i--) copy2.push([n - i, 8]);
  const format = formats.get(word(copy1)) ?? formats.get(word(copy2));
  if (!format) throw new Error("qr: no valid format information");
  const { level, mask } = format;

  // 7.10, Annex D: version information; bit i at (n-11 + i%3, i/3) and transposed.
  if (version >= 7) {
    const want = bch(version, 0x1f25);
    const read = (t: boolean) => {
      let v = 0;
      for (let i = 0; i < 18; i++) {
        const [a, b] = [n - 11 + (i % 3), Math.floor(i / 3)];
        if (t ? dark(b, a) : dark(a, b)) v |= 1 << i;
      }
      return v;
    };
    if (read(false) !== want && read(true) !== want) throw new Error(`qr: version information does not match size ${n}`);
  }

  // 6.3: function patterns, which hold no data bits.
  const fn = Array.from({ length: n }, () => new Array<boolean>(n).fill(false));
  const reserve = (x0: number, y0: number, w: number, h: number) => {
    for (let y = y0; y < y0 + h; y++) for (let x = x0; x < x0 + w; x++) fn[y]![x] = true;
  };
  reserve(0, 0, 9, 9); // finder + separator + format (6.3.3, 7.9.1)
  reserve(n - 8, 0, 8, 9);
  reserve(0, n - 8, 9, 8); // includes the dark module at (8, n-8)
  reserve(6, 0, 1, n); // timing patterns (6.3.5)
  reserve(0, 6, n, 1);
  const centres = alignment[version - 1]!;
  const last = centres.length - 1;
  centres.forEach((cy, a) =>
    centres.forEach((cx, b) => {
      if ((a === 0 && b === 0) || (a === 0 && b === last) || (a === last && b === 0)) return; // finder corners
      reserve(cx - 2, cy - 2, 5, 5);
    }),
  );
  if (version >= 7) {
    reserve(n - 11, 0, 3, 6);
    reserve(0, n - 11, 6, 3);
  }

  // 7.7.3, Figure 21: two-column zigzag from the bottom right, skipping the
  // vertical timing column; unmask (7.8) as we go.
  const bits: number[] = [];
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let v = 0; v < n; v++) {
      const y = upward ? n - 1 - v : v;
      for (const x of [right, right - 1]) {
        if (!fn[y]![x]) bits.push(+dark(x, y) ^ +masks[mask]!(y, x));
      }
    }
  }
  const total = Math.floor(bits.length / 8); // any remainder bits (7.7.3) are dropped
  const codewords = Array.from({ length: total }, (_, i) => bits.slice(i * 8, i * 8 + 8).reduce((w, b) => (w << 1) | b, 0));

  // 7.6, Figure 15: blocks are interleaved codeword by codeword; the shorter
  // blocks come first. Only the data codewords are de-interleaved.
  const nb = blockCount[level][version - 1]!;
  const dataTotal = total - nb * ecPerBlock[level][version - 1]!;
  const shortLen = Math.floor(dataTotal / nb);
  const shortCount = nb - (dataTotal % nb);
  const blocks: number[][] = Array.from({ length: nb }, () => []);
  let k = 0;
  for (let i = 0; i <= shortLen; i++) {
    blocks.forEach((block, b) => {
      if (i < shortLen || b >= shortCount) block.push(codewords[k++]!);
    });
  }
  const data = blocks.flat();

  // 7.4: segments of mode indicator, character count and data.
  let pos = 0;
  const read = (len: number) => {
    if (pos + len > data.length * 8) throw new Error("qr: segment runs past the data codewords");
    let v = 0;
    for (let i = 0; i < len; i++, pos++) v = (v << 1) | ((data[pos >> 3]! >> (7 - (pos & 7))) & 1);
    return v;
  };
  const num = (len: number, digits: number) => {
    const v = read(len);
    if (v >= 10 ** digits) throw new Error("qr: bad numeric group");
    return String(v).padStart(digits, "0");
  };
  const alnumChar = (i: number) => {
    const c = alnum[i];
    if (c === undefined) throw new Error("qr: bad alphanumeric value");
    return c;
  };
  const large = version >= 10; // 7.4.1, Table 3: count lengths for v1–9, v10–26
  let out = "";
  while (data.length * 8 - pos >= 4) {
    const mode = read(4);
    if (mode === 0) break; // terminator (7.4.9)
    if (mode === 1) {
      // numeric (7.4.4): 3 digits per 10 bits, then 2 in 7 or 1 in 4
      let count = read(large ? 12 : 10);
      for (; count >= 3; count -= 3) out += num(10, 3);
      if (count === 2) out += num(7, 2);
      if (count === 1) out += num(4, 1);
    } else if (mode === 2) {
      // alphanumeric (7.4.5): 2 characters per 11 bits, then 1 in 6
      let count = read(large ? 11 : 9);
      for (; count >= 2; count -= 2) {
        const v = read(11);
        out += alnumChar(Math.floor(v / 45)) + alnumChar(v % 45);
      }
      if (count === 1) out += alnumChar(read(6));
    } else if (mode === 4) {
      // byte (7.4.6), read as UTF-8
      const count = read(large ? 16 : 8);
      const bytes = Uint8Array.from({ length: count }, () => read(8));
      out += new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } else {
      const names: Record<number, string> = { 7: "ECI", 8: "Kanji", 3: "structured append", 5: "FNC1", 9: "FNC1" };
      throw new Error(`qr: unsupported mode ${names[mode] ?? mode.toString(2).padStart(4, "0")}`);
    }
  }
  return out;
}
