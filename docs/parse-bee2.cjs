// Парсинг констант из bee2 bign_params.c + полная верификация трёх кривых
const fs = require('fs');
const src = fs.readFileSync('docs/bee2-bign-params.c', 'utf8');

const grab = (name) => {
  const re = new RegExp(name + '\\[[0-9]+\\]\\s*=\\s*\\{([^}]+)\\}');
  const m = src.match(re);
  if (!m) throw new Error('not found: ' + name);
  return [...m[1].matchAll(/0x([0-9A-Fa-f]{2})/g)].map((x) => parseInt(x[1], 16));
};

const le = (arr) => arr.reduce((v, x, i) => v + BigInt(x) * (1n << BigInt(8 * i)), 0n);
const w32 = (v, n) => {
  const o = [];
  for (let i = 0; i < n; i++) { o.push((v & 0xFFFFFFFFn).toString(16).toUpperCase().padStart(8, '0')); v >>= 32n; }
  return o.join(' ');
};

const modPow = (B, e, m) => { let r = 1n, bb = B % m; while (e > 0n) { if (e & 1n) r = r * bb % m; bb = bb * bb % m; e >>= 1n; } return r; };

for (const l of [128, 192, 256]) {
  const n = l / 4; // байт
  const p = le(grab(`curve${l}v1_p`));
  const b = le(grab(`curve${l}v1_b`));
  const q = le(grab(`curve${l}v1_q`));
  const yG = le(grab(`curve${l}v1_yG`));
  const a = p - 3n;

  const onC = (yG * yG % p) === b;
  const sqrtOk = modPow(b, (p + 1n) / 4n, p) === yG;

  const add = (P, Q) => {
    if (!P) return Q;
    if (!Q) return P;
    const [x1, y1] = P, [x2, y2] = Q;
    if (x1 === x2 && (y1 + y2) % p === 0n) return null;
    let lam;
    if (x1 === x2 && y1 === y2) {
      if (y1 === 0n) return null;
      lam = ((3n * x1 * x1 + a) * modPow(2n * y1, p - 2n, p)) % p;
    } else {
      lam = ((y2 - y1) * modPow(((x2 - x1) % p + p) % p, p - 2n, p)) % p;
    }
    lam = ((lam % p) + p) % p;
    const x3 = ((lam * lam - x1 - x2) % p + p) % p;
    return [x3, ((lam * (x1 - x3) - y1) % p + p) % p];
  };
  const mul = (k, P) => { let R = null, N = P; while (k > 0n) { if (k & 1n) R = add(R, N); N = add(N, N); k >>= 1n; } return R; };
  const qOk = mul(q, [0n, yG]) === null;

  console.log(`l=${l}: p=${w32(p, n / 4).slice(0, 20)}... yG^2==b: ${onC}, sqrt(b)==yG: ${sqrtOk}, qG==inf: ${qOk}`);
  if (l === 256) {
    console.log('  b  =', w32(b, 16));
    console.log('  yG =', w32(yG, 16));
    console.log('  q  =', w32(q, 16));
  }
  if (l === 192) {
    console.log('  b  =', w32(b, 12));
    console.log('  yG =', w32(yG, 12));
  }
}
