/* wrench — the machine.

   A small engine drawn with WebGL2, with one working part for each posture pillar:

     patrol           the piston, connecting rod and crank   tempo slows, then stalls
     capacity         the glass reservoir                    fills toward the brim
     security         the gearbox panels                     loosen, hang, go missing
     vulnerabilities  the cylinder casting and its finish    corrosion spreads over the metal
     compliance       the bolts                              back out, then drop away
     backups          the flywheel and its belt              slips, wobbles, stops
     certificates     the inspection tag and its seal        tarnishes, then the wire snaps
     forecast         the pressure gauge                     the needle creeps into the red

   A pillar that has not been measured is drawn as a blueprint outline, never as a
   healthy part. The picture is arithmetic over /api/posture — the same numbers as the
   score ring — and nothing else: no model is asked what the machine looks like.

   Everything is built here from code. No library, no model files, no images.

     WrenchEngine.mount(container, { onPick(key), onHover(key) })  →  { set(posture, meta), highlight(key), destroy() }
     or null where WebGL2 is not available. */
(function () {
'use strict';

const PI = Math.PI, TAU = PI * 2;
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const lerp = (a, b, t) => a + (b - a) * t;
const sstep = (a, b, x) => { const t = clamp((x - a) / (b - a)); return t * t * (3 - 2 * t); };
const norm3 = (v) => { const l = Math.hypot(v[0], v[1], v[2]) || 1; return [v[0] / l, v[1] / l, v[2] / l]; };
const dot3 = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross3 = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];

// ---------- matrices: 4x4, column-major ----------
function mIdent() { return new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]); }
function mMul(a, b) {
  const o = new Float32Array(16);
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++)
    o[c * 4 + r] = a[r] * b[c * 4] + a[4 + r] * b[c * 4 + 1] + a[8 + r] * b[c * 4 + 2] + a[12 + r] * b[c * 4 + 3];
  return o;
}
function mChain(...ms) { let o = ms[0]; for (let i = 1; i < ms.length; i++) o = mMul(o, ms[i]); return o; }
function mTrans(x, y, z) { const o = mIdent(); o[12] = x; o[13] = y; o[14] = z; return o; }
function mScale(x, y = x, z = x) { const o = mIdent(); o[0] = x; o[5] = y; o[10] = z; return o; }
function mRotX(a) { const c = Math.cos(a), s = Math.sin(a), o = mIdent(); o[5] = c; o[6] = s; o[9] = -s; o[10] = c; return o; }
function mRotY(a) { const c = Math.cos(a), s = Math.sin(a), o = mIdent(); o[0] = c; o[2] = -s; o[8] = s; o[10] = c; return o; }
function mRotZ(a) { const c = Math.cos(a), s = Math.sin(a), o = mIdent(); o[0] = c; o[1] = s; o[4] = -s; o[5] = c; return o; }
function mPersp(fovy, asp, n, f) {
  const t = 1 / Math.tan(fovy / 2), o = new Float32Array(16);
  o[0] = t / asp; o[5] = t; o[10] = (f + n) / (n - f); o[11] = -1; o[14] = 2 * f * n / (n - f); return o;
}
function mOrtho(l, r, b, t, n, f) {
  const o = mIdent(); o[0] = 2 / (r - l); o[5] = 2 / (t - b); o[10] = -2 / (f - n);
  o[12] = -(r + l) / (r - l); o[13] = -(t + b) / (t - b); o[14] = -(f + n) / (f - n); return o;
}
function mLook(eye, at, up) {
  const z = norm3([eye[0] - at[0], eye[1] - at[1], eye[2] - at[2]]), x = norm3(cross3(up, z)), y = cross3(z, x);
  return new Float32Array([x[0], y[0], z[0], 0, x[1], y[1], z[1], 0, x[2], y[2], z[2], 0, -dot3(x, eye), -dot3(y, eye), -dot3(z, eye), 1]);
}
const X_AXIS = mRotZ(-PI / 2);   // turns a shape built along y to lie along +x
const Z_AXIS = mRotX(PI / 2);    // … along +z
const UP_Z = mRotX(-PI / 2);     // a flat outline drawn in (x, z) stands up in (x, y)

// ---------- outlines ----------
// A 2D outline with rounded corners. pts: [x, y, radius?]. Each point carries the outline's
// normal on the side it arrives from (a) and the side it leaves by (b) — the same at a smooth
// point, different at a crease — and a miter (m) to offset the outline along.
function outline(pts, closed = true, k = 4) {
  const n = pts.length, out = [];
  const seg = (i) => { const p = pts[i], q = pts[(i + 1) % n], dx = q[0] - p[0], dy = q[1] - p[1], l = Math.hypot(dx, dy) || 1; return [dx / l, dy / l, l]; };
  const round = (i) => (closed || (i > 0 && i < n - 1)) && pts[i][2] > 0;
  for (let i = 0; i < n; i++) {
    const p = pts[i], ip = (i - 1 + n) % n, iq = (i + 1) % n;
    const d0 = closed || i > 0 ? seg(ip) : null, d1 = closed || i < n - 1 ? seg(i) : null;
    const n0 = d0 && [d0[1], -d0[0]], n1 = d1 && [d1[1], -d1[0]];
    if (!d0 || !d1) { const m = n0 || n1; out.push({ x: p[0], y: p[1], ax: m[0], ay: m[1], bx: m[0], by: m[1], mx: m[0], my: m[1] }); continue; }
    const turn = Math.atan2(d0[0] * d1[1] - d0[1] * d1[0], d0[0] * d1[0] + d0[1] * d1[1]), at = Math.abs(turn);
    if (p[2] > 0 && at > 1e-3) {
      const tl = Math.min(p[2] * Math.tan(at / 2), d0[2] * (round(ip) ? .5 : 1), d1[2] * (round(iq) ? .5 : 1));
      const r = tl / Math.tan(at / 2), s = turn > 0 ? 1 : -1;
      const sx = p[0] - d0[0] * tl, sy = p[1] - d0[1] * tl, cx = sx - s * n0[0] * r, cy = sy - s * n0[1] * r;
      const a0 = Math.atan2(n0[1], n0[0]), steps = Math.max(2, Math.ceil(k * at / (PI / 2)));
      for (let j = 0; j <= steps; j++) {
        const a = a0 + turn * j / steps, nx = Math.cos(a), ny = Math.sin(a);
        out.push({ x: cx + s * r * nx, y: cy + s * r * ny, ax: nx, ay: ny, bx: nx, by: ny, mx: nx, my: ny });
      }
    } else {
      const d = Math.max(1 + n0[0] * n1[0] + n0[1] * n1[1], .25);
      out.push({ x: p[0], y: p[1], ax: n0[0], ay: n0[1], bx: n1[0], by: n1[1], mx: (n0[0] + n1[0]) / d, my: (n0[1] + n1[1]) / d });
    }
  }
  out.closed = closed; return out;
}
function circle(r, n, inward = false) {
  const o = [], s = inward ? -1 : 1;
  for (let i = 0; i < n; i++) {
    const a = TAU * i / n * s, c = Math.cos(a) * s, d = Math.sin(a) * s;
    o.push({ x: r * Math.cos(a), y: r * Math.sin(a), ax: c, ay: d, bx: c, by: d, mx: c, my: d });
  }
  o.closed = true; return o;
}
// an arc of a profile: (r·cos a, cy + r·sin a) with exact normals, for domes and balls
function arc(r, a0, a1, n, cx = 0, cy = 0) {
  const o = [];
  for (let i = 0; i <= n; i++) { const a = lerp(a0, a1, i / n), c = Math.cos(a), s = Math.sin(a); o.push({ x: cx + r * c, y: cy + r * s, ax: c, ay: s, bx: c, by: s, mx: c, my: s }); }
  o.closed = false; return o;
}
// round the corners of a path in space
function roundPath(pts, r, k = 7) {
  const out = [pts[0]];
  for (let i = 1; i < pts.length - 1; i++) {
    const p = pts[i], a = pts[i - 1], b = pts[i + 1];
    const d0 = norm3([p[0] - a[0], p[1] - a[1], p[2] - a[2]]), d1 = norm3([b[0] - p[0], b[1] - p[1], b[2] - p[2]]);
    const cs = clamp(dot3(d0, d1), -1, 1), turn = Math.acos(cs);
    if (turn < 1e-3) { out.push(p); continue; }
    const tl = r * Math.tan(turn / 2), w = norm3([d1[0] - d0[0] * cs, d1[1] - d0[1] * cs, d1[2] - d0[2] * cs]);
    const s = [p[0] - d0[0] * tl, p[1] - d0[1] * tl, p[2] - d0[2] * tl], c = [s[0] + w[0] * r, s[1] + w[1] * r, s[2] + w[2] * r];
    for (let j = 0; j <= k; j++) {
      const f = turn * j / k, cf = Math.cos(f), sf = Math.sin(f);
      out.push([c[0] + r * (-w[0] * cf + d0[0] * sf), c[1] + r * (-w[1] * cf + d0[1] * sf), c[2] + r * (-w[2] * cf + d0[2] * sf)]);
    }
  }
  out.push(pts[pts.length - 1]); return out;
}

// ---------- materials: sRGB colour, roughness, metalness, kind ----------
// kind: 0 iron, steel and paint (rusts) · 1 brass and copper (tarnishes) · 2 inert · 3 wood
//       4 belt · 5 decal (colour × atlas) · 6 lamp · 7 liquid · 8 hole
const MAT = {
  enamel: [24, 84, 170, .28, 0, 0], navy: [15, 32, 72, .3, 0, 0], black: [30, 32, 38, .34, 0, 0], iron: [96, 99, 104, .48, 1, 0],
  steel: [208, 212, 218, .2, 1, 0], steelD: [132, 136, 144, .3, 1, 0],
  brass: [230, 182, 96, .2, 1, 1], copper: [226, 134, 94, .24, 1, 1],
  red: [172, 30, 26, .28, 0, 0], rubber: [34, 32, 30, .78, 0, 4], wood: [120, 74, 42, .26, 0, 3],
  wax: [156, 22, 28, .32, 0, 2], white: [236, 232, 222, .5, 0, 2], hole: [0, 0, 0, 1, 0, 8],
  dial: [255, 255, 255, .42, 0, 5], plate: [232, 186, 100, .3, 1, 5],
  lamp: [255, 255, 255, .1, 0, 6], liquid: [255, 255, 255, .06, 0, 7],
};

// ---------- geometry ----------
// Vertex: position, normal, uv (floats) + colour, roughness, metalness, ao, extra, kind (bytes).
class Geo {
  constructor() {
    this.cv = 4096; this.ci = 8192; this.f = new Float32Array(this.cv * 8); this.b = new Uint8Array(this.cv * 8);
    this.ix = new Uint32Array(this.ci); this.nv = 0; this.ni = 0; this.m = mIdent(); this.st = []; this.pt = new Uint8Array(8);
    this.paint('steel');
  }
  paint(name, extra = 0) {
    const m = MAT[name], p = this.pt;
    p[0] = m[0]; p[1] = m[1]; p[2] = m[2]; p[3] = m[3] * 255; p[4] = m[4] * 255; p[5] = 255; p[6] = extra * 255; p[7] = m[5];
    return this;
  }
  push(...ms) { this.st.push(this.m); this.m = mChain(this.m, ...ms); return this; }
  pop() { this.m = this.st.pop(); return this; }
  v(x, y, z, nx, ny, nz, u = 0, w = 0, extra) {
    if (this.nv === this.cv) {
      this.cv *= 2; const f = new Float32Array(this.cv * 8), b = new Uint8Array(this.cv * 8);
      f.set(this.f); b.set(this.b); this.f = f; this.b = b;
    }
    const m = this.m, i = this.nv * 8, f = this.f;
    f[i] = m[0] * x + m[4] * y + m[8] * z + m[12]; f[i + 1] = m[1] * x + m[5] * y + m[9] * z + m[13]; f[i + 2] = m[2] * x + m[6] * y + m[10] * z + m[14];
    const a = m[0] * nx + m[4] * ny + m[8] * nz, b = m[1] * nx + m[5] * ny + m[9] * nz, c = m[2] * nx + m[6] * ny + m[10] * nz, l = Math.hypot(a, b, c) || 1;
    f[i + 3] = a / l; f[i + 4] = b / l; f[i + 5] = c / l; f[i + 6] = u; f[i + 7] = w;
    this.b.set(this.pt, i); if (extra !== undefined) this.b[i + 6] = extra * 255;
    return this.nv++;
  }
  tri(a, b, c) {
    if (this.ni + 3 > this.ci) { this.ci *= 2; const n = new Uint32Array(this.ci); n.set(this.ix); this.ix = n; }
    this.ix[this.ni++] = a; this.ix[this.ni++] = b; this.ix[this.ni++] = c;
  }
  quad(a, b, c, d) { this.tri(a, b, c); this.tri(a, c, d); }

  // Sweep a profile (x = out from the loop, y = up) round a loop lying flat in (x, z).
  sweep(loop, prof, o = {}) {
    const L = loop.length, P = prof.length, lc = loop.closed !== false, pc = !!prof.closed;
    const expand = (pts, n, closed) => {
      const items = [], start = [], end = []; let len = 0;
      for (let j = 0; j <= n; j++) {
        if (j === n && !closed) break;
        const q = pts[j % n];
        if (j) len += Math.hypot(q.x - pts[j - 1].x, q.y - pts[j - 1].y);
        end[j] = items.length; items.push([q, q.ax, q.ay, len, j % n]);
        if (j < n) { if (q.ax * q.bx + q.ay * q.by < .9995) { start[j] = items.length; items.push([q, q.bx, q.by, len, j]); } else start[j] = end[j]; }
      }
      return [items, start, end];
    };
    const [cols, cs, ce] = expand(loop, L, lc), [rows, rs, re] = expand(prof, P, pc), nc = cols.length, base = this.nv;
    for (const r of rows) {
      const p = r[0];
      for (const c of cols) {
        const q = c[0];
        this.v(q.x + q.mx * p.x, p.y, q.y + q.my * p.x, c[1] * r[1], r[2], c[2] * r[1], c[3], r[3], o.extra ? o.extra(c[4], L) : undefined);
      }
    }
    for (let i = 0; i < (pc ? P : P - 1); i++) {
      for (let j = 0; j < (lc ? L : L - 1); j++) {
        const a = base + rs[i] * nc, b = base + re[i + 1] * nc;
        this.quad(a + cs[j], a + ce[j + 1], b + ce[j + 1], b + cs[j]);
      }
    }
    const cap = (row, ny) => {
      const p = prof[row]; let cx = 0, cz = 0;
      for (const q of loop) { cx += q.x; cz += q.y; }
      const c = this.v(cx / L, p.y, cz / L, 0, ny, 0), first = this.nv;
      for (const q of loop) this.v(q.x + q.mx * p.x, p.y, q.y + q.my * p.x, 0, ny, 0);
      for (let j = 0; j < L; j++) this.tri(c, first + j, first + (j + 1) % L);
    };
    if (o.cap0) cap(0, -1);
    if (o.cap1) cap(P - 1, 1);
    return this;
  }
  lathe(prof, segs = 64) { return this.sweep(circle(0, segs), prof); }
  // a solid of revolution from corner points [radius, height, corner radius?]
  turn(pts, segs = 64, closed = false, k = 4) { return this.lathe(outline(pts, closed, k), segs); }
  cyl(r, h, bev = .008, segs = 48) { return this.turn([[0, 0], [r, 0, bev], [r, h, bev], [0, h]], segs); }
  box(w, h, d, r = .01, cr = r * 2) {
    const x = w / 2, y = h / 2, z = d / 2;
    return this.sweep(outline([[-x, -z, cr], [x, -z, cr], [x, z, cr], [-x, z, cr]], true, 3),
      outline([[-1.5 * r, -y], [0, -y, r], [0, y, r], [-1.5 * r, y]], false, 3), { cap0: 1, cap1: 1 });
  }
  // a flat slab cut to an outline of [x, z, corner radius], from y0 to y1
  slab(pts, y0, y1, r = .008, k = 3) {
    return this.sweep(outline(pts, true, k), outline([[-1.5 * r, y0], [0, y0, r], [0, y1, r], [-1.5 * r, y1]], false, 3), { cap0: 1, cap1: 1 });
  }
  // the same slab with a round hole through it at (hx, hz)
  holed(pts, y0, y1, r, hx, hz, hr) {
    const loop = outline(pts, true, 4), L = loop.length;
    this.sweep(loop, outline([[-1.5 * r, y0], [0, y0, r], [0, y1, r], [-1.5 * r, y1]], false, 3));
    for (const [y, s] of [[y0, -1], [y1, 1]]) {
      const b0 = this.nv;
      for (const q of loop) {
        const x = q.x - q.mx * 1.5 * r, z = q.y - q.my * 1.5 * r, a = Math.atan2(z - hz, x - hx);
        this.v(x, y, z, 0, s, 0); this.v(hx + hr * Math.cos(a), y, hz + hr * Math.sin(a), 0, s, 0);
      }
      for (let j = 0; j < L; j++) { const a = b0 + j * 2, b = b0 + ((j + 1) % L) * 2; this.quad(a, b, b + 1, a + 1); }
    }
    return this.push(mTrans(hx, 0, hz)).sweep(circle(hr, 72, true), outline([[0, y0], [0, y1]], false)).pop();
  }
  ball(r, segs = 32) { return this.lathe(arc(r, -PI / 2, PI / 2, Math.ceil(segs / 2)), segs); }
  disc(r, segs = 32) { return this.lathe(outline([[r, 0], [0, 0]], false), segs); }
  // a rectangle in (x, y) facing +z, mapped to a region of the atlas
  plate(w, h, u0, v0, u1, v1) {
    const x = w / 2, y = h / 2;
    this.quad(this.v(-x, -y, 0, 0, 0, 1, u0, v1), this.v(x, -y, 0, 0, 0, 1, u1, v1), this.v(x, y, 0, 0, 0, 1, u1, v0), this.v(-x, y, 0, 0, 0, 1, u0, v0));
    return this;
  }
  // a round face in (x, z) facing +y, mapped to a region of the atlas (top of the picture at -z)
  face(r, u0, v0, u1, v1, segs = 64) {
    const c = this.v(0, 0, 0, 0, 1, 0, (u0 + u1) / 2, (v0 + v1) / 2), first = this.nv;
    for (let i = 0; i < segs; i++) {
      const a = TAU * i / segs, x = Math.cos(a), z = Math.sin(a);
      this.v(r * x, 0, r * z, 0, 1, 0, lerp(u0, u1, .5 + x / 2), lerp(v0, v1, .5 + z / 2));
    }
    for (let i = 0; i < segs; i++) this.tri(c, first + i, first + (i + 1) % segs);
    return this;
  }
  // a tube along a path; rad may vary along it, squash flattens the section
  tube(path, rad, segs = 16, o = {}) {
    const n = path.length, T = [], sq = o.squash || [1, 1], base = this.nv;
    for (let i = 0; i < n; i++) { const a = path[Math.max(0, i - 1)], b = path[Math.min(n - 1, i + 1)]; T.push(norm3([b[0] - a[0], b[1] - a[1], b[2] - a[2]])); }
    let N = o.up ? o.up.slice() : (Math.abs(T[0][1]) < .9 ? [0, 1, 0] : [1, 0, 0]), len = 0;
    const frames = [];
    for (let i = 0; i < n; i++) {
      const t = T[i], d = dot3(N, t); N = norm3([N[0] - t[0] * d, N[1] - t[1] * d, N[2] - t[2] * d]);
      const B = cross3(t, N), r = typeof rad === 'function' ? rad(i / (n - 1)) : rad, p = path[i];
      if (i) len += Math.hypot(p[0] - path[i - 1][0], p[1] - path[i - 1][1], p[2] - path[i - 1][2]);
      frames.push([N, B, r]);
      for (let k = 0; k <= segs; k++) {
        const a = TAU * k / segs, c = Math.cos(a), s = Math.sin(a);
        this.v(p[0] + (N[0] * c * sq[0] + B[0] * s * sq[1]) * r, p[1] + (N[1] * c * sq[0] + B[1] * s * sq[1]) * r, p[2] + (N[2] * c * sq[0] + B[2] * s * sq[1]) * r,
          N[0] * c / sq[0] + B[0] * s / sq[1], N[1] * c / sq[0] + B[1] * s / sq[1], N[2] * c / sq[0] + B[2] * s / sq[1], len, k / segs);
      }
    }
    for (let i = 0; i < n - 1; i++) for (let k = 0; k < segs; k++) { const a = base + i * (segs + 1) + k, b = a + segs + 1; this.quad(a, a + 1, b + 1, b); }
    if (o.cap !== false) for (const e of [0, n - 1]) {
      const p = path[e], t = T[e], s = e ? 1 : -1, [N2, B, r] = frames[e], c = this.v(p[0], p[1], p[2], t[0] * s, t[1] * s, t[2] * s), first = this.nv;
      for (let k = 0; k < segs; k++) {
        const a = TAU * k / segs, ca = Math.cos(a), sa = Math.sin(a);
        this.v(p[0] + (N2[0] * ca * sq[0] + B[0] * sa * sq[1]) * r, p[1] + (N2[1] * ca * sq[0] + B[1] * sa * sq[1]) * r, p[2] + (N2[2] * ca * sq[0] + B[2] * sa * sq[1]) * r, t[0] * s, t[1] * s, t[2] * s);
      }
      for (let k = 0; k < segs; k++) this.tri(c, first + k, first + (k + 1) % segs);
    }
    return this;
  }
  // a hex bolt on y: the washer seats at y = 0 and the shank runs below it
  bolt(s) {
    this.paint('steel').push(mTrans(0, -1.7 * s, 0)).cyl(.5 * s, 1.7 * s, .04 * s, 14).pop();
    this.cyl(1.24 * s, .15 * s, .035 * s, 28);
    const hex = []; for (let k = 0; k < 6; k++) { const a = TAU * k / 6; hex.push([s * Math.cos(a), s * Math.sin(a), .07 * s]); }
    this.sweep(outline(hex, true, 2), outline([[-.3 * s, .15 * s], [0, .15 * s], [0, .74 * s, .1 * s], [-.22 * s, .84 * s]], false, 3), { cap1: 1 });
    return this.push(mTrans(0, .84 * s, 0)).turn([[.62 * s, 0], [.56 * s, .05 * s, .02 * s], [0, .05 * s]], 20).pop();
  }
  // a round-head screw on y
  screw(r) { return this.lathe(arc(r, 0, PI / 2, 5, 0, -r * .45).map((p) => ({ ...p, y: Math.max(0, p.y) })), 16); }
  // a spur gear about y, centred on y = 0: toothed rim, web or spokes, hub
  gear(N, mod, w, o = {}) {
    const rp = N * mod / 2, rf = rp - 1.2 * mod, p = TAU / N, pts = [], h = w / 2, c = Math.min(.01, w * .12);
    const fl = [[rf, .34, .14], [rp - .4 * mod, .29, .5], [rp + .45 * mod, .2, .5], [rp + mod, .12, .1]];
    for (let k = 0; k < N; k++) {
      for (let s = -1; s <= 1; s += 2) for (let q = 0; q < 4; q++) {
        const [r, ht, cr] = fl[s < 0 ? q : 3 - q], a = p * k + s * ht * p;
        pts.push([r * Math.cos(a), r * Math.sin(a), cr * mod]);
      }
    }
    const loop = outline(pts, true, 2), L = loop.length, ri = rf - (o.rim ?? mod * 1.5), rh = o.hub ?? Math.max(.045, rp * .3), wh = o.hubW ?? w * 1.5;
    this.sweep(loop, outline([[-c, -h], [0, -h + c], [0, h - c], [-c, h]], false));
    for (const s of [-1, 1]) {
      const b0 = this.nv;
      for (const q of loop) {
        const x = q.x - q.mx * c, z = q.y - q.my * c, a = Math.atan2(z, x);
        this.v(x, s * h, z, 0, s, 0); this.v(ri * Math.cos(a), s * h, ri * Math.sin(a), 0, s, 0);
      }
      for (let j = 0; j < L; j++) { const a = b0 + j * 2, b = b0 + ((j + 1) % L) * 2; this.quad(a, b, b + 1, a + 1); }
    }
    this.sweep(circle(ri, 72, true), outline([[0, -h], [0, h]], false));
    if (o.spokes) {
      for (let k = 0; k < o.spokes; k++) {
        const a = TAU * (k + .5) / o.spokes, path = [];
        for (let t = 0; t <= 6; t++) { const r = lerp(rh * .8, ri + .006, t / 6); path.push([r * Math.cos(a), 0, r * Math.sin(a)]); }
        this.tube(path, (t) => lerp(w * .44, w * .3, t), 14, { up: [0, 1, 0], squash: [.6, 1.3], cap: false });
      }
    } else this.turn([[rh * .8, -w * .2], [ri + .004, -w * .2], [ri + .004, w * .2], [rh * .8, w * .2]], 48, true);
    return this.turn([[0, -wh / 2], [rh, -wh / 2, .008], [rh, wh / 2, .008], [0, wh / 2]], 40);
  }
}

// ---------- the machine ----------
const BY = .16, AY = .98, CX = .7, PZ = .72, CR = .26, RL = .9, FX = 1.55, FY = 1.02, RX = -.35, RZ = -.62;
const GB = { x0: 1.1, x1: 1.95, y0: BY, y1: 1.4, z0: .08, z1: .54 };
const G1 = [1.3, AY], G3 = [1.605, .869], G4 = [1.78, 1.172];
const GAUGE = mChain(mTrans(-1.0, 1.99, PZ - .02), mRotX(-.2), Z_AXIS);
const GOV = mChain(mTrans(-1.45, 1.555, PZ), mScale(1.25));
const HOOK = [-1.45, 1.004, 1.27], STACK = [-1.5, 2.02, .24], LAMP = [-1.85, BY + 1.65, -.95];
const UV = { dial: [0, 0, .5, .5], tag: [.5, 0, .75, .375], plate: [0, .5, 1, .6875], scale: [.75, 0, .8125, .5] };
const KEYS = ['capacity', 'security', 'vulnerabilities', 'compliance', 'backups', 'certificates', 'forecast', 'patrol'];

function buildMachine() {
  const objs = [], by = {};
  const add = (name, pillar, geo, o) => {
    const ob = Object.assign({ name, pillar, geo, pass: 'solid', model: mIdent(), vis: true, corr: 1, shake: 1 }, o);
    objs.push(ob); by[name] = ob; return ob;
  };

  // ---- the plinth ----
  const pl = new Geo();
  pl.paint('wood').push(mTrans(.2, -.15, .125)).box(5.2, .3, 3.2, .028, .16).pop();
  pl.paint('brass').push(mTrans(.2, -.15, 1.728)).box(1.2, .2, .014, .004, .025).pop();
  pl.paint('plate').push(mTrans(.2, -.15, 1.7362)).plate(1.0, .15, ...UV.plate).pop();
  pl.paint('brass'); for (const s of [-1, 1]) pl.push(mTrans(.2 + s * .55, -.15, 1.735), Z_AXIS).screw(.014).pop();
  add('plinth', null, pl, { shake: 0, corr: 0 });

  // ---- the bed, the bearings and everything fixed to them ----
  const fr = new Geo(), sb = new Geo(), holes = new Geo().paint('hole');
  fr.paint('black').push(mTrans(.2, .095, .125)).box(4.6, .13, 2.65, .018, .12).pop();
  fr.paint('steelD'); for (const x of [-1.85, .2, 2.25]) for (const z of [-.95, 1.2]) fr.push(mTrans(x, 0, z)).cyl(.1, .032, .008, 32).pop();
  const pedestal = (x, z, ay, sr) => {
    const h = ay - BY;
    fr.paint('enamel').push(mTrans(x, BY, z));
    fr.push(mTrans(0, .022, 0)).box(.48, .044, .2, .008, .03).pop();
    fr.push(UP_Z).slab([[-.17, .03, .02], [.17, .03, .02], [.085, h - .06, .03], [-.085, h - .06, .03]], -.05, .05, .012).pop();
    fr.push(mTrans(0, h, 0), Z_AXIS).turn([[sr + .012, -.07, .004], [.115, -.07, .014], [.115, .07, .014], [sr + .012, .07, .004]], 56, true).pop();
    fr.paint('brass').push(mTrans(0, h, 0), Z_AXIS).turn([[sr + .001, -.082, .003], [sr + .03, -.082, .006], [sr + .03, .082, .006], [sr + .001, .082, .003]], 48, true).pop();
    fr.paint('enamel').push(mTrans(0, h + .118, 0)).box(.27, .04, .1, .008, .02).pop();
    fr.paint('brass').push(mTrans(0, h + .138, 0)).turn([[0, 0], [.02, 0, .003], [.02, .012], [.03, .02, .004], [.03, .05, .008], [.012, .06, .004], [.012, .07, .004], [0, .07]], 24).pop();
    fr.pop();
    for (const s of [-1, 1]) {
      sb.push(mTrans(x + s * .1, BY + h + .138, z)).bolt(.022).pop();
      sb.push(mTrans(x + s * .2, BY + .044, z)).bolt(.024).pop();
    }
  };
  pedestal(CX, .47, AY, .06); pedestal(CX, -.25, AY, .06); pedestal(FX, -.56, FY, .05); pedestal(FX, -.98, FY, .05);

  // the gearbox cage and the bars that carry its shafts
  fr.paint('black');
  for (const x of [GB.x0 + .025, GB.x1 - .025]) for (const z of [GB.z0 + .025, GB.z1 - .025]) fr.push(mTrans(x, (GB.y0 + GB.y1) / 2, z)).box(.05, GB.y1 - GB.y0, .05, .006).pop();
  for (const y of [GB.y0 + .025, GB.y1 - .025]) {
    for (const z of [GB.z0 + .025, GB.z1 - .025]) fr.push(mTrans((GB.x0 + GB.x1) / 2, y, z)).box(GB.x1 - GB.x0, .05, .05, .006).pop();
    for (const x of [GB.x0 + .025, GB.x1 - .025]) fr.push(mTrans(x, y, (GB.z0 + GB.z1) / 2)).box(.05, .05, GB.z1 - GB.z0, .006).pop();
  }
  fr.paint('steelD');
  for (const [, y] of [G1, G3, G4]) for (const z of [GB.z0 + .045, GB.z1 - .045]) fr.push(mTrans((GB.x0 + GB.x1) / 2, y, z)).box(GB.x1 - GB.x0 - .09, .05, .022, .004).pop();

  // the crosshead guide
  fr.paint('enamel').push(mTrans(-.255, AY, PZ - .115)).box(.97, .36, .03, .008).pop();
  for (const x of [-.6, .1]) {
    fr.push(mTrans(x, (BY + AY - .18) / 2, PZ - .115)).box(.09, AY - .18 - BY, .05, .008).pop();
    fr.push(mTrans(x, BY + .015, PZ - .115)).box(.2, .03, .14, .006).pop();
  }
  fr.paint('steel'); for (const s of [-1, 1]) fr.push(mTrans(-.26, AY + s * .13, PZ)).box(.94, .034, .085, .006).pop();
  fr.paint('steelD'); for (const s of [-1, 1]) for (const x of [-.68, .16]) fr.push(mTrans(x, AY + s * .13, PZ - .06)).box(.05, .034, .1, .004).pop();

  // the feed pipe from the reservoir to the steam chest, with its valve
  fr.paint('copper').tube(roundPath([[RX - .3, BY + .11, RZ], [-1.3, BY + .11, RZ], [-1.3, BY + .11, .2], [-1.3, 1.41, .2], [-1.3, 1.41, .53]], .09, 8), .034, 20);
  fr.paint('brass');
  for (const x of [RX - .32, -.82, -1.08]) fr.push(mTrans(x, BY + .11, RZ), X_AXIS).turn([[.034, -.02], [.058, -.02, .005], [.058, .02, .005], [.034, .02]], 6, true).pop();
  fr.push(mTrans(-1.3, 1.41, .5), Z_AXIS).turn([[.034, -.02], [.062, -.02, .005], [.062, .02, .005], [.034, .02]], 28, true).pop();
  fr.push(mTrans(-.95, BY + .11, RZ)).ball(.066, 28).cyl(.016, .34, .003, 14);
  fr.push(mTrans(0, .08, 0)).turn([[.016, 0], [.034, 0, .004], [.034, .03, .004], [.016, .03]], 6, true).pop();
  fr.paint('red').push(mTrans(0, .33, 0)).lathe(arc(.013, 0, TAU, 10, .092, 0), 44).turn([[0, -.012], [.026, -.012, .004], [.026, .014, .004], [0, .014]], 20);
  for (let k = 0; k < 5; k++) { const a = TAU * k / 5; fr.tube([[.02 * Math.cos(a), 0, .02 * Math.sin(a)], [.09 * Math.cos(a), 0, .09 * Math.sin(a)]], .0075, 8, { cap: false }); }
  fr.pop().pop();

  // the exhaust stack
  fr.paint('steelD').push(mTrans(STACK[0], BY, STACK[2]))
    .turn([[0, 0], [.1, 0, .006], [.1, .03, .006], [.06, .042, .01], [.06, 1.74], [.076, 1.79, .01], [.086, 1.86, .008], [.07, 1.86, .003], [.056, 1.79], [.056, 1.5], [0, 1.5]], 48);
  fr.paint('brass').turn([[.06, 1.56], [.068, 1.56, .003], [.068, 1.6, .003], [.06, 1.6]], 48, true).pop();
  fr.paint('steelD').tube([[STACK[0], 1.41, .53], [STACK[0], 1.41, STACK[2] + .04]], .04, 20);

  // the signal lamp's mast and cage
  fr.paint('steelD').push(mTrans(LAMP[0], BY, LAMP[2])).turn([[0, 0], [.075, 0, .006], [.075, .025, .006], [.024, .042, .01], [.022, 1.5], [0, 1.5]], 24);
  fr.paint('brass').turn([[0, 1.48], [.062, 1.48, .004], [.074, 1.52, .01], [.074, 1.55, .004], [.05, 1.55]], 40);
  for (let k = 0; k < 4; k++) {
    const a = TAU * (k + .5) / 4, path = [];
    for (let i = 0; i <= 12; i++) { const t = i / 12, r = .066 * Math.cos(t * PI / 2), y = 1.55 + .12 * Math.min(1, t * 2.2) + .075 * Math.sin(t * PI / 2); path.push([r * Math.cos(a), y, r * Math.sin(a)]); }
    fr.tube(path, .0045, 6, { cap: false });
  }
  fr.push(mTrans(0, 1.76, 0)).ball(.018, 14).pop().pop();
  add('frame', null, fr);
  add('bolts', 'compliance', sb);

  const lens = new Geo().paint('lamp').push(mTrans(LAMP[0], BY, LAMP[2]));
  const lp = outline([[.05, 1.55], [.05, 1.662]], false).concat(arc(.05, 0, PI / 2, 8, 0, 1.662).slice(1)); lp.closed = false;
  lens.lathe(lp, 32).pop();
  add('lamp', null, lens, { corr: 0 });

  // ---- vulnerabilities: the cylinder casting ----
  const cy = new Geo();
  cy.paint('enamel').push(mTrans(-1.77, AY, PZ), X_AXIS)
    .turn([[0, .03], [.365, .03, .012], [.365, .09, .012], [.3, .09, .025], [.3, .95, .025], [.365, .95, .012], [.365, 1.01, .012], [0, 1.01]], 96);
  cy.paint('brass'); for (const y of [.22, .52, .82]) cy.turn([[.3, y - .018], [.309, y - .018, .004], [.309, y + .018, .004], [.3, y + .018]], 96, true);
  cy.paint('steel').turn([[0, -.03], [.07, -.03, .012], [.075, -.005, .01], [.335, -.005, .012], [.335, .03], [0, .03]], 96)
    .turn([[0, 1.01], [.335, 1.01], [.335, 1.045, .012], [.1, 1.045, .01], [.095, 1.14, .012], [0, 1.14]], 96);
  cy.paint('brass').turn([[.04, 1.14], [.078, 1.14, .006], [.078, 1.19, .006], [.04, 1.19]], 6, true).pop();
  for (const x of [-1.52, -.98]) {
    cy.paint('enamel').push(mTrans(x, 0, PZ));
    cy.push(mTrans(0, BY + .02, 0)).box(.2, .04, .62, .008).pop();
    cy.push(mTrans(0, (BY + AY - .2) / 2 + .02, 0)).box(.09, AY - .2 - BY, .5, .01).pop().pop();
  }
  cy.paint('enamel').push(mTrans(-1.25, 1.275, PZ)).box(.46, .1, .26, .01).pop().push(mTrans(-1.25, 1.41, PZ)).box(.62, .22, .4, .014).pop();
  cy.paint('steel').push(mTrans(-1.25, 1.5375, PZ)).box(.68, .035, .46, .008, .03).pop();
  cy.paint('brass').push(mTrans(-.94, 1.41, PZ), X_AXIS).turn([[0, 0], [.05, 0, .004], [.05, .03, .006], [.03, .04, .004], [.03, .08, .004], [0, .08]], 6).pop();
  add('cylinder', 'vulnerabilities', cy);

  // ---- compliance: the bolts that can back out ----
  const seats = [];
  for (const dx of [-.28, 0, .28]) for (const dz of [-.18, .18]) seats.push([mTrans(-1.25 + dx, 1.555, PZ + dz), .03]);
  for (let k = 0; k < 8; k++) {
    const a = TAU * (k + .5) / 8, y = AY + .285 * Math.sin(a), z = PZ + .285 * Math.cos(a);
    seats.push([mChain(mTrans(-.725, y, z), X_AXIS), .026]); seats.push([mChain(mTrans(-1.775, y, z), mRotZ(PI / 2)), .026]);
  }
  for (const x of [-1.95, 2.35]) for (const z of [-1.05, 1.3]) seats.push([mTrans(x, BY, z), .034]);
  const boltGeo = {};
  seats.forEach(([m, s], i) => {
    holes.push(m, mTrans(0, .0012, 0)).disc(.58 * s, 14).pop();
    boltGeo[s] = boltGeo[s] || new Geo().bolt(s);
    add('bolt' + i, 'compliance', boltGeo[s], { seat: m, size: s, bolt: i });
  });
  add('holes', null, holes, { corr: 0 });

  // ---- patrol: piston rod and crosshead, connecting rod, crank ----
  const xh = new Geo();
  xh.paint('steel').push(mTrans(-.88, 0, PZ), X_AXIS).cyl(.033, .88, .006, 28).pop();
  xh.paint('steelD'); for (const s of [-1, 1]) xh.push(mTrans(0, 0, PZ + s * .046)).box(.15, .19, .028, .008).pop();
  xh.push(mTrans(-.062, 0, PZ)).box(.05, .19, .12, .008).pop();
  xh.paint('brass'); for (const s of [-1, 1]) xh.push(mTrans(0, s * .104, PZ)).box(.17, .018, .1, .005).pop();
  xh.paint('steel').push(mTrans(0, 0, PZ - .075), Z_AXIS).cyl(.03, .15, .006, 24).pop();
  add('crosshead', 'patrol', xh);

  const rod = new Geo();
  rod.paint('steel').push(mTrans(0, 0, PZ));
  rod.push(Z_AXIS).turn([[.031, -.03, .004], [.062, -.03, .008], [.062, .03, .008], [.031, .03, .004]], 40, true).pop();
  rod.tube([[.05, 0, 0], [RL * .5, 0, 0], [RL - .075, 0, 0]], (t) => lerp(.026, .037, t), 20, { up: [0, 0, 1], squash: [.6, 1.25], cap: false });
  rod.push(mTrans(RL, 0, 0), Z_AXIS).turn([[.05, -.036, .004], [.088, -.036, .01], [.088, .036, .01], [.05, .036, .004]], 48, true).pop();
  rod.paint('brass').push(mTrans(RL, 0, 0), Z_AXIS).turn([[.0425, -.04, .002], [.053, -.04, .004], [.053, .04, .004], [.0425, .04, .002]], 40, true).pop();
  rod.pop();
  add('rod', 'patrol', rod);

  const ck = new Geo();
  ck.paint('steel').push(mTrans(0, 0, -.5), Z_AXIS).cyl(.06, 1.14, .012, 40).pop();
  ck.push(mTrans(0, 0, .62), Z_AXIS)
    .turn([[0, -.035], [.34, -.035, .012], [.34, .035, .012], [.305, .035, .004], [.296, .018, .004], [.11, .018, .004], [.1, .035, .004], [0, .035]], 96).pop();
  ck.push(mTrans(CR, 0, .64), Z_AXIS).cyl(.042, .19, .008, 32).pop();
  ck.paint('brass').push(mTrans(CR, 0, .805), Z_AXIS).turn([[0, 0], [.06, 0, .006], [.06, .028, .008], [0, .028]], 6).pop();
  const cw = [];
  for (let i = 0; i <= 14; i++) { const a = lerp(118, 242, i / 14) * PI / 180; cw.push([.292 * Math.cos(a), .292 * Math.sin(a), i % 14 ? .2 : .02]); }
  for (let i = 14; i >= 0; i--) { const a = lerp(118, 242, i / 14) * PI / 180; cw.push([.135 * Math.cos(a), .135 * Math.sin(a), i % 14 ? .2 : .02]); }
  ck.push(UP_Z).slab(cw, -.668, -.636, .006).pop();
  ck.paint('hole'); for (const a of [-58, 58]) ck.push(mTrans(.2 * Math.cos(a * PI / 180), .2 * Math.sin(a * PI / 180), .6392), Z_AXIS).disc(.045, 24).pop();
  ck.paint('brass').push(mTrans(0, .032, .52), Z_AXIS).cyl(.092, .05, .008, 40).pop();
  ck.paint('steelD');
  for (const z of [.375, -.12]) {
    ck.push(mTrans(0, 0, z), Z_AXIS).turn([[.06, 0], [.088, 0, .006], [.088, .04, .006], [.06, .04]], 32, true).pop();
    ck.push(mTrans(0, .08, z + .02)).cyl(.013, .02, .003, 6).pop();
  }
  ck.paint('steel').push(mTrans(0, 0, .3), Z_AXIS).gear(24, .025, .06, { spokes: 6 }).pop();
  ck.paint('black').push(mTrans(0, 0, -.42), Z_AXIS)
    .turn([[0, -.052], [.172, -.052, .006], [.172, -.04, .004], [.15, -.032, .006], [.153, 0, .2], [.15, .032, .006], [.172, .04, .004], [.172, .052, .006], [.12, .052, .004], [.115, .03, .004], [.07, .03, .004], [.066, .052, .004], [0, .052]], 64).pop();
  add('crank', 'patrol', ck);

  // ---- backups: flywheel and belt ----
  const fw = new Geo();
  fw.paint('steel').push(mTrans(0, 0, -.77), Z_AXIS)
    .turn([[.67, -.07, .015], [.72, -.07, .004], [.72, -.085, .004], [.785, -.085, .02], [.785, .085, .02], [.72, .085, .004], [.72, .07, .004], [.67, .07, .015]], 144, true);
  fw.paint('brass').turn([[.785, -.012], [.789, -.012, .002], [.789, .012, .002], [.785, .012]], 144, true);
  fw.paint('enamel').turn([[0, -.14], [.07, -.14, .01], [.075, -.1, .006], [.135, -.085, .014], [.135, .085, .014], [.075, .1, .006], [.07, .14, .01], [0, .14]], 56);
  fw.paint('brass').turn([[0, .14], [.05, .14, .004], [.05, .16, .008], [0, .165]], 6).pop();
  fw.paint('enamel');
  for (let k = 0; k < 6; k++) {
    const path = [];
    for (let i = 0; i <= 14; i++) { const t = i / 14, r = lerp(.12, .685, t), a = TAU * k / 6 + .42 * Math.sin(t * PI) * (1 - t * .35); path.push([r * Math.cos(a), r * Math.sin(a), -.77]); }
    fw.tube(path, (t) => lerp(.05, .034, t), 16, { up: [0, 0, 1], squash: [.62, 1.2], cap: false });
  }
  fw.paint('steel').push(mTrans(0, 0, -1.06), Z_AXIS).cyl(.05, .78, .01, 32).pop();
  fw.paint('black').push(mTrans(0, 0, -.42), Z_AXIS)
    .turn([[0, -.052], [.322, -.052, .006], [.322, -.04, .004], [.3, -.032, .006], [.303, 0, .3], [.3, .032, .006], [.322, .04, .004], [.322, .052, .006], [.27, .052, .004], [.262, .028, .004], [.09, .028, .004], [.084, .052, .004], [0, .052]], 96).pop();
  fw.paint('hole'); for (let k = 0; k < 5; k++) { const a = TAU * k / 5; fw.push(mTrans(.176 * Math.cos(a), .176 * Math.sin(a), -.3915), Z_AXIS).disc(.05, 24).pop(); }
  add('flywheel', 'backups', fw);

  const c1 = [CX, AY], r1 = .156, c2 = [FX, FY], r2 = .306;
  const be = Math.atan2(c2[1] - c1[1], c2[0] - c1[0]), de = Math.acos((r1 - r2) / Math.hypot(c2[0] - c1[0], c2[1] - c1[1]));
  const loop = [], wt = [];
  const wrap = (c, r, a0, a1) => {
    const n = Math.ceil((a1 - a0) / .1);
    for (let i = 0; i <= n; i++) { const a = lerp(a0, a1, i / n), x = Math.cos(a), y = Math.sin(a); loop.push({ x: c[0] + r * x, y: c[1] + r * y, ax: x, ay: y, bx: x, by: y, mx: x, my: y }); wt.push(0); }
  };
  const run = (c, r, d, a) => {
    const x = Math.cos(a), y = Math.sin(a);
    for (let i = 1; i < 18; i++) { const t = i / 18; loop.push({ x: lerp(c[0] + r * x, d[0] + (d === c1 ? r1 : r2) * x, t), y: lerp(c[1] + r * y, d[1] + (d === c1 ? r1 : r2) * y, t), ax: x, ay: y, bx: x, by: y, mx: x, my: y }); wt.push(Math.sin(PI * t)); }
  };
  wrap(c1, r1, be + de, be + TAU - de); run(c1, r1, c2, be - de); wrap(c2, r2, be - de, be + de); run(c2, r2, c1, be + de);
  loop.closed = true;
  const bl = new Geo().paint('rubber').push(mTrans(0, 0, -.42), UP_Z);
  bl.sweep(loop, outline([[0, -.04, .004], [.02, -.04, .004], [.02, .04, .004], [0, .04, .004]], true, 2), { extra: (j) => wt[j] }).pop();
  add('belt', 'backups', bl, { corr: 0 });

  const bb = new Geo().paint('rubber');
  bb.tube(roundPath([[.02, BY + .012, -.5], [.4, BY + .012, -.42], [CX - .165, .5, -.42], [CX - .165, AY + .04, -.42], [CX, AY + .17, -.42], [CX + .165, AY + .04, -.42],
    [CX + .175, .5, -.42], [CX + .3, BY + .012, -.42], [CX + .62, BY + .012, -.36], [CX + .8, BY + .012, -.16]], .11, 6), .04, 12, { up: [0, 0, 1], squash: [1, .26] });
  add('beltOff', 'backups', bb, { corr: 0, vis: false });

  // ---- capacity: the reservoir ----
  const rs = new Geo().push(mTrans(RX, BY, RZ));
  rs.paint('brass').turn([[0, 0], [.37, 0, .008], [.37, .035, .008], [.31, .06, .02], [.3, .15, .015], [.285, .18, .006], [.285, .2, .004], [.262, .2]], 96);
  rs.push(mTrans(0, 1.38, 0)).turn([[.262, 0], [.285, 0, .004], [.3, .015, .008], [.3, .07, .02], [.19, .11, .03], [.075, .11, .012], [.075, .15, .006], [0, .15]], 96).pop();
  rs.turn([[.28, 1.43], [.365, 1.43, .006], [.365, 1.452, .006], [.28, 1.452]], 96, true);
  const kn = []; for (let i = 0; i < 72; i++) { const a = TAU * i / 72, r = .094 + (i % 2) * .006; kn.push([r * Math.cos(a), r * Math.sin(a)]); }
  rs.sweep(outline(kn, true), outline([[-.03, 1.53], [0, 1.53, .006], [0, 1.585, .008], [-.03, 1.585]], false, 2), { cap1: 1 });
  rs.turn([[0, 1.585], [.03, 1.585, .004], [.03, 1.6, .006], [0, 1.605]], 24);
  for (const d of [100, 220, 340]) {
    const a = d * PI / 180;
    rs.paint('steel').push(mTrans(.335 * Math.cos(a), .03, .335 * Math.sin(a))).cyl(.011, 1.44, .003, 14);
    rs.paint('brass').push(mTrans(0, 1.44, 0)).turn([[0, -.02], [.024, -.02, .004], [.024, 0, .004], [0, 0]], 6).ball(.02, 16).pop().pop();
  }
  const sa = 68 * PI / 180;
  rs.push(mTrans(.31 * Math.cos(sa), .79, .31 * Math.sin(sa)), mRotY(PI / 2 - sa)).paint('brass').box(.056, 1.14, .008, .003)
    .paint('plate').push(mTrans(0, 0, .0048)).plate(.046, 1.1, ...UV.scale).pop().pop();
  rs.pop();
  add('reservoir', 'capacity', rs);
  add('liquid', 'capacity', new Geo().paint('liquid').turn([[0, 0], [.26, 0, .006], [.26, 1, .006], [0, 1]], 72), { pass: 'liquid', corr: 0 });
  add('glass', 'capacity', new Geo().push(mTrans(RX, BY + .19, RZ)).lathe(outline([[.27, 0], [.27, 1.2]], false), 96).pop(), { pass: 'glass', corr: 0 });

  // ---- forecast: the pressure gauge ----
  const ga = new Geo().paint('brass');
  ga.push(mTrans(-1.0, 1.555, PZ - .06)).turn([[0, 0], [.046, 0, .004], [.046, .03, .006], [.022, .042, .004], [.022, .26]], 6).pop();
  ga.push(GAUGE).turn([[0, -.11], [.185, -.11, .03], [.215, -.03, .012], [.215, .014, .008], [.188, .014, .003], [.184, -.004]], 96)
    .paint('dial').push(mTrans(0, -.004, 0)).face(.184, ...UV.dial, 96).pop().pop();
  add('gauge', 'forecast', ga);
  const nd = new Geo().paint('red').slab([[-.0022, -.15, .001], [.0022, -.15, .001], [.007, .04, .003], [-.007, .04, .003]], .006, .0095, .001);
  nd.paint('brass').push(mTrans(0, .006, 0)).turn([[0, 0], [.02, 0, .003], [.02, .008, .004], [.008, .014, .004], [0, .014]], 20).pop();
  add('needle', 'forecast', nd);
  add('gaugeGlass', 'forecast', new Geo().push(GAUGE).lathe(outline([[.188, .012], [.12, .024, .12], [0, .03]], false, 6), 64).pop(), { pass: 'glass', corr: 0 });

  // ---- security: the gearbox panels and the gears behind them ----
  const mkGear = (parts) => {
    const g = new Geo();
    for (const [N, w, z, paint, o] of parts) g.paint(paint).push(mTrans(0, 0, z), Z_AXIS).gear(N, .025, w, o).pop();
    return g.paint('steel').push(mTrans(0, 0, GB.z0 + .03), Z_AXIS).cyl(.022, GB.z1 - GB.z0 - .06, .004, 20).pop();
  };
  add('gear1', 'security', mkGear([[24, .05, .3, 'brass', { spokes: 6 }], [8, .06, .42, 'steel', {}]]));
  add('gear3', 'security', mkGear([[18, .05, .42, 'brass', { spokes: 5 }]]));
  add('gear4', 'security', mkGear([[10, .05, .42, 'steel', {}]]));
  const rect = (w, h, cr, n = 10) => {
    const x = w / 2, y = h / 2, c = [[-x, -y], [x, -y], [x, y], [-x, y]], pts = [];
    c.forEach((p, i) => { const q = c[(i + 1) % 4]; pts.push([p[0], p[1], cr]); for (let j = 1; j < n; j++) pts.push([lerp(p[0], q[0], j / n), lerp(p[1], q[1], j / n)]); });
    return pts;
  };
  const PORT = [.035, .01, .215];
  const panel = (w, h, port) => {
    const g = new Geo().paint('navy').push(UP_Z);
    if (port) g.holed(rect(w, h, .035), -.008, .008, .004, PORT[0], PORT[1], PORT[2]); else g.slab(rect(w, h, .035, 1), -.008, .008, .004);
    g.pop();
    if (port) {
      g.paint('brass').push(mTrans(PORT[0], PORT[1], 0), Z_AXIS)
        .turn([[PORT[2] - .014, -.009, .002], [PORT[2] + .036, -.009, .004], [PORT[2] + .036, .016, .007], [PORT[2] + .012, .024, .006], [PORT[2] - .014, .016, .004]], 96, true);
      for (let k = 0; k < 8; k++) { const a = TAU * (k + .5) / 8; g.push(mTrans((PORT[2] + .02) * Math.cos(a), .019, (PORT[2] + .02) * Math.sin(a))).screw(.011).pop(); }
      g.pop();
    } else {
      // louvres
      const n = h > .7 ? 5 : 3;
      for (let i = 0; i < n; i++) g.push(mTrans(0, (i - (n - 1) / 2) * .075, .0085), mRotX(-.5)).box(w * .6, .012, .05, .004, .012).pop();
    }
    g.paint('brass');
    for (const sx of [-1, 0, 1]) for (const sy of [-1, 0, 1]) {
      if ((!sx && !sy) || (!sx && w < .6) || (!sy && h < .7) || (port && !sx !== !sy)) continue;
      g.push(mTrans(sx * (w / 2 - .04), sy * (h / 2 - .04), .008), Z_AXIS).screw(.016).pop();
    }
    return g;
  };
  const cxm = (GB.x0 + GB.x1) / 2, czm = (GB.z0 + GB.z1) / 2;
  // in the order they come loose: the lid, the end, the lower front, the front with its window, the back
  [[.83, .44, mChain(mTrans(cxm, GB.y1 + .009, czm), mRotX(-PI / 2)), 0], [.44, 1.22, mChain(mTrans(GB.x1 + .009, .78, czm), mRotY(PI / 2)), -1],
    [.83, .4, mTrans(cxm, .37, GB.z1 + .009), 1], [.83, .8, mTrans(cxm, .99, GB.z1 + .009), 1, true],
    [.83, 1.22, mChain(mTrans(cxm, .78, GB.z0 - .009), mRotY(PI)), 1]]
    .forEach(([w, h, m, side, port], i) => add('panel' + i, 'security', panel(w, h, port), { seat: m, w, h, side, panel: i }));
  add('port', 'security', new Geo().push(mTrans(PORT[0], PORT[1], 0), Z_AXIS).lathe(outline([[PORT[2], .002], [PORT[2] * .6, .014, .12], [0, .018]], false, 6), 64).pop(), { pass: 'glass', corr: 0 });

  // ---- patrol, again: a flyball governor on the steam chest — the faster the rounds, the wider it swings ----
  const gv = new Geo().paint('brass').push(GOV)
    .turn([[0, 0], [.062, 0, .005], [.062, .018, .005], [.034, .034, .01], [.028, .085, .008], [.04, .096, .004], [.04, .112, .004], [0, .112]], 40).pop();
  add('gov', 'patrol', gv);
  const gsp = new Geo().paint('steel').push(mTrans(0, .112, 0)).cyl(.0105, .29, .002, 20).pop();
  gsp.paint('brass').push(mTrans(0, .385, 0)).turn([[.0105, -.014], [.026, -.014, .004], [.026, .014, .004], [.0105, .014]], 24, true).pop()
    .push(mTrans(0, .422, 0)).ball(.02, 20).pop();
  add('govSpin', 'patrol', gsp);
  add('govSleeve', 'patrol', new Geo().paint('brass').turn([[.0108, -.02], [.03, -.02, .004], [.036, -.007, .003], [.036, .007, .003], [.03, .02, .004], [.0108, .02]], 28, true));
  const garm = new Geo().paint('steel').tube([[0, 0, 0], [0, -.15, 0]], .0055, 10).push(mTrans(0, 0, -.012), Z_AXIS).cyl(.008, .024, .002, 12).pop();
  garm.paint('brass').push(mTrans(0, -.15, 0)).ball(.043, 40).pop();
  const glink = new Geo().paint('steel').tube([[0, 0, 0], [0, -.09, 0]], .0045, 10);
  for (const y of [0, -.09]) glink.push(mTrans(0, y, -.01), Z_AXIS).cyl(.007, .02, .002, 12).pop();
  for (const i of [0, 1]) { add('govArm' + i, 'patrol', garm); add('govLink' + i, 'patrol', glink); }

  // ---- certificates: the inspection tag on its stand ----
  const sd = new Geo().paint('brass');
  sd.push(mTrans(-1.55, BY, 1.27)).turn([[0, 0], [.08, 0, .006], [.08, .02, .006], [.03, .036, .01], [.018, .07, .01], [.018, .09]], 32).pop();
  sd.tube(roundPath([[-1.55, BY + .07, 1.27], [-1.55, 1.02, 1.27], [-1.36, 1.02, 1.27], [-1.36, .94, 1.27]], .085, 8), .016, 16);
  sd.push(mTrans(-1.36, .93, 1.27)).ball(.026, 16).pop();
  add('stand', 'certificates', sd);
  const tg = new Geo().paint('steelD');
  tg.push(Z_AXIS).lathe(arc(.004, 0, TAU, 6, .018, 0), 20).pop().tube([[0, -.018, 0], [0, -.118, 0]], .0035, 6);
  tg.paint('brass').push(UP_Z).slab([[-.085, -.37, .012], [.085, -.37, .012], [.085, -.15, 0], [.05, -.1, .01], [-.05, -.1, .01], [-.085, -.15, 0]], -.004, .004, .0015).pop();
  tg.push(mTrans(0, -.127, .0045), Z_AXIS).lathe(arc(.005, 0, TAU, 6, .015, 0), 20).pop();
  tg.paint('plate').push(mTrans(0, -.25, .0052)).plate(.15, .21, ...UV.tag).pop();
  tg.paint('wax').push(mTrans(0, -.062, 0), Z_AXIS).turn([[0, -.012], [.03, -.012, .008], [.036, 0, .01], [.03, .012, .008], [.016, .016, .006], [0, .012]], 24).pop();
  add('tag', 'certificates', tg);

  return { objs, by };
}

// ---------- shaders ----------
const GLSL_NOISE = `
float h13(vec3 p) { p = fract(p * .1031); p += dot(p, p.zyx + 31.32); return fract((p.x + p.y) * p.z); }
float vn(vec3 x) {
  vec3 i = floor(x), f = fract(x); f = f * f * (3. - 2. * f);
  return mix(mix(mix(h13(i), h13(i + vec3(1, 0, 0)), f.x), mix(h13(i + vec3(0, 1, 0)), h13(i + vec3(1, 1, 0)), f.x), f.y),
             mix(mix(h13(i + vec3(0, 0, 1)), h13(i + vec3(1, 0, 1)), f.x), mix(h13(i + vec3(0, 1, 1)), h13(i + vec3(1, 1, 1)), f.x), f.y), f.z);
}
float fbm(vec3 p) { float s = 0., a = .5; for (int i = 0; i < 4; i++) { s += a * vn(p); p = p * 2.03 + vec3(7.1, 3.3, 5.7); a *= .5; } return s / .9375; }
float ign(vec2 p) { return fract(52.9829189 * fract(dot(p, vec2(.06711056, .00583715)))); }
`;
// The room the machine is photographed in: a soft gradient and four softboxes, as a function
// of direction. Blurring it by roughness is done analytically, so there is no cube map.
const GLSL_ENV = `
uniform vec3 uKey, uKeyCol, uZen, uHor, uGnd; uniform float uStrip;
float sbox(vec3 d, vec3 c, float hl, float hw, float s) {
  vec3 a = normalize(cross(c, vec3(0., 1., 0.))), b = cross(c, a);
  return (1. - smoothstep(hl - s, hl + s, abs(dot(d, a)))) * (1. - smoothstep(hw - s, hw + s, abs(dot(d, b))))
    * smoothstep(-s, s, dot(d, c)) * (hl / (hl + s)) * (hw / (hw + s));
}
vec3 env(vec3 d, float r) {
  float s = .025 + r * r * 1.25;
  vec3 c = mix(uGnd, mix(uHor, uZen, clamp(d.y, 0., 1.)), smoothstep(-.2 - s, .2 + s, d.y));
  c += uKeyCol * 3. * sbox(d, uKey, .42, .26, s);
  c += vec3(1., .98, .95) * uStrip * 3.2 * sbox(d, normalize(vec3(.3, .92, -.15)), .95, .05, s);
  c += vec3(.75, .86, 1.) * uStrip * 2.6 * sbox(d, normalize(vec3(.88, .2, -.42)), .09, .55, s);
  c += vec3(.8, .88, 1.) * uStrip * 1.8 * sbox(d, normalize(vec3(-.55, .35, -.76)), .14, .5, s);
  return c;
}
`;
const VS_MAIN = `#version 300 es
layout(location=0) in vec3 aPos; layout(location=1) in vec3 aNrm; layout(location=2) in vec2 aUv;
layout(location=3) in vec4 aCol; layout(location=4) in vec4 aMat;
uniform mat4 uVP, uModel, uView, uShadow; uniform float uTime, uFlutter;
out vec3 vW, vN, vObj, vV; out vec2 vUv; out vec4 vCol, vMat, vSh;
void main() {
  vec3 p = aPos; float kind = aMat.w * 255.;
  if (kind > 3.5 && kind < 4.5) p.y += sin(aUv.x * 11. + uTime * 19.) * aMat.z * uFlutter;
  vec4 w = uModel * vec4(p, 1.);
  vW = w.xyz; vN = mat3(uModel) * aNrm; vObj = aPos; vV = (uView * w).xyz; vUv = aUv; vCol = aCol; vMat = aMat; vSh = uShadow * w;
  gl_Position = uVP * w;
}`;
const FS_MAIN = `#version 300 es
precision highp float; precision highp sampler2DShadow;
in vec3 vW, vN, vObj, vV; in vec2 vUv; in vec4 vCol, vMat, vSh;
out vec4 o;
uniform vec3 uCam, uLamp, uLiquid, uAccent;
uniform float uCorr, uHeat, uHi, uTime, uAlpha, uScroll, uAo, uEnc;
uniform mat4 uView; uniform vec4 uProj; uniform vec2 uInv;
uniform sampler2DShadow uShTex; uniform sampler2D uDepth, uAtlas;
const float PI = 3.14159265;
${GLSL_NOISE}${GLSL_ENV}
vec3 viewPos(vec2 uv, float d) {
  float z = -uProj.w / (d * 2. - 1. + uProj.z);
  return vec3((uv * 2. - 1.) * -z / uProj.xy, z);
}
// Occlusion from the depth of what is nearby on screen: the shading in the gaps between parts.
float ssao(vec3 P, vec3 N) {
  vec2 uv = gl_FragCoord.xy * uInv;
  float R = .13, rpx = R * uProj.y * .5 / -P.z, ang = ign(gl_FragCoord.xy) * 6.2832, occ = 0.;
  for (int i = 0; i < 12; i++) {
    float f = (float(i) + .5) / 12., a = ang + float(i) * 2.39996;
    vec2 suv = uv + vec2(cos(a) * uInv.x / uInv.y, sin(a)) * sqrt(f) * rpx;
    vec3 v = viewPos(suv, texture(uDepth, suv).r) - P;
    float vv = dot(v, v);
    occ += max(0., dot(v, N) - .012) / (vv + .0004) * step(vv, R * R * 2.5);
  }
  return clamp(1. - occ * R * .2, 0., 1.);
}
float shadow(vec3 N) {
  vec3 p = vSh.xyz / vSh.w * .5 + .5;
  if (p.z > 1. || p.x < 0. || p.x > 1. || p.y < 0. || p.y > 1.) return 1.;
  float bias = .0012 + .0035 * (1. - max(dot(N, uKey), 0.)), s = 0., t = 1. / float(textureSize(uShTex, 0).x);
  for (int x = -1; x <= 1; x++) for (int y = -1; y <= 1; y++) s += texture(uShTex, vec3(p.xy + vec2(x, y) * t * 1.3, p.z - bias));
  return s / 9.;
}
vec3 envBRDF(vec3 f0, float r, float nv) {
  vec4 q = r * vec4(-1., -.0275, -.572, .022) + vec4(1., .0425, 1.04, -.04);
  vec2 ab = vec2(-1.04, 1.04) * (min(q.x * q.x, exp2(-9.28 * nv)) * q.x + q.y) + q.zw;
  return f0 * ab.x + ab.y;
}
vec3 ggx(vec3 N, vec3 V, vec3 L, vec3 f0, float a) {
  vec3 H = normalize(L + V);
  float nl = max(dot(N, L), 0.), nv = max(dot(N, V), 1e-3), nh = max(dot(N, H), 0.), a2 = a * a, d = nh * nh * (a2 - 1.) + 1.;
  vec3 F = f0 + (1. - f0) * pow(1. - max(dot(V, H), 0.), 5.);
  return F * (a2 / (PI * d * d)) * (.5 / mix(2. * nl * nv, nl + nv, a)) * nl;
}
void main() {
  int kind = int(vMat.w * 255. + .5);
  if (kind == 8) { o = vec4(vec3(.003) * uEnc, uAlpha); return; }
  vec3 N = normalize(vN), V = normalize(uCam - vW);
  // how fast the surface turns here: the spread of normals inside this pixel, and where the edges are
  vec3 nx = dFdx(N), ny = dFdy(N); float nvar = dot(nx, nx) + dot(ny, ny);
  float edge = smoothstep(40., 110., sqrt(nvar / (dot(dFdx(vW), dFdx(vW)) + dot(dFdy(vW), dFdy(vW)) + 1e-9)));
  vec3 base = pow(vCol.rgb, vec3(2.2)), emis = vec3(0.);
  float rough = vCol.a, metal = vMat.x, ao = vMat.y;
  if (kind == 5) base *= pow(texture(uAtlas, vUv).rgb, vec3(2.2));
  else if (kind == 4) { float s = fract(vUv.x * 2.6 - uScroll); base = mix(base, vec3(.16, .13, .1), smoothstep(0., .015, s) * (1. - smoothstep(.05, .065, s))); }
  else if (kind == 3) {
    float w = fbm(vec3(vObj.x * .8, vObj.y * 4., vObj.z * 4.));
    float ring = fract(vObj.z * 2.6 + vObj.y * 1.5 + w * 1.7); ring = smoothstep(0., .7, ring) * (1. - smoothstep(.82, 1., ring));
    base = mix(vec3(.105, .04, .016), vec3(.36, .17, .07), ring * .8 + .1) * (.78 + .4 * vn(vec3(vObj.x * 2.5, vObj.y * 70., vObj.z * 70.)));
    rough = .2 + .12 * ring;
  }
  else if (kind == 6) { emis = uLamp; base = mix(vec3(.5), uLamp, .5); rough = .08; }
  else if (kind == 7) { base = uLiquid; rough = .05; emis = uLiquid * (.22 + .1 * vn(vObj * 9. + vec3(0., -uTime * .4, 0.))); }
  if (kind <= 1) {
    rough = clamp(rough * (1. + (vn(vObj * 85.) - .5) * mix(.04, .9, smoothstep(.22, .45, rough))), .045, 1.);
    if (uCorr > .002) {
      // corrosion grows from noise: first on the edges and in specks, then in patches, and at
      // the worst it still leaves islands of the old finish
      float n = fbm(vObj * 5.5) * .72 + fbm(vObj * 21. + 3.) * .28 + edge * .12, th = .82 - .42 * uCorr;
      float m = smoothstep(th, th + .05, n), rim = smoothstep(th - .08, th, n) * (1. - m);
      vec3 dpx = dFdx(vW), dpy = dFdy(vW); float hx = dFdx(n), hy = dFdy(n);
      vec3 r1 = cross(dpy, N), r2 = cross(N, dpx); float det = dot(dpx, r1);
      N = normalize(N - (m + rim) * .035 * (hx * r1 + hy * r2) / (abs(det) + 1e-7) * sign(det));
      if (kind == 0) {
        vec3 rust = mix(vec3(.03, .012, .007), vec3(.19, .058, .015), fbm(vObj * 37.));
        rust = mix(rust, vec3(.42, .17, .04), smoothstep(.5, .78, fbm(vObj * 8. + 11.)) * .5);
        if (metal < .5) {   // paint chips back to bare metal along the edges first
          float chip = edge * smoothstep(.3, .55, vn(vObj * 70.)) * smoothstep(0., .3, uCorr);
          base = mix(base, vec3(.3, .31, .33), chip * .85); metal = mix(metal, 1., chip * .85); rough = mix(rough, .38, chip);
        }
        base = mix(base * (1. - .55 * rim), rust, m); rough = mix(mix(rough, .7, rim), .93, m); metal *= 1. - m;
      } else {
        float tar = smoothstep(0., .55, uCorr);
        base = mix(base, base * vec3(.42, .3, .2), tar * .75); rough = mix(rough, .5, tar * .6);
        base = mix(base, mix(vec3(.07, .26, .21), vec3(.2, .5, .4), fbm(vObj * 29.)), m * .9); rough = mix(rough, .9, m); metal *= 1. - m * .9;
      }
    }
  }
  float nv = max(dot(N, V), 1e-3), a = max(rough * rough, .002);
  // a highlight narrower than a pixel sparkles: widen it by how much the normal turns in the pixel
  a = sqrt(min(a * a + min(.5 * nvar, .18), 1.)); rough = sqrt(a);
  vec3 f0 = mix(vec3(.04), base, metal), diff = base * (1. - metal);
  float occ = ao * (uAo > .5 ? ssao(vV, normalize(mat3(uView) * N)) : 1.);
  vec3 col = (diff / PI * max(dot(N, uKey), 0.) + ggx(N, V, uKey, f0, a)) * uKeyCol * 2.6 * shadow(N);
  vec3 fill = normalize(vec3(.75, .35, .55));
  col += (diff / PI * max(dot(N, fill), 0.) + ggx(N, V, fill, f0, a)) * vec3(.55, .62, .75) * .5;
  float so = clamp(pow(nv + occ, exp2(-16. * rough - 1.)) - 1. + occ, 0., 1.);
  col += diff * env(N, 1.) * occ + env(reflect(-V, N), rough) * envBRDF(f0, rough, nv) * so;
  // a part in the red is outlined in a slow red glow — a warning light, not a change of material
  if (uHeat > .001) col += vec3(1.5, .13, .04) * uHeat * pow(1. - nv, 3.4) * .8;
  col = min(col, vec3(24.));
  col += emis + uAccent * uHi * (.035 + .5 * pow(1. - nv, 3.));
  o = vec4(col * uEnc, uAlpha);
}`;
const VS_DEPTH = `#version 300 es
layout(location=0) in vec3 aPos; layout(location=2) in vec2 aUv; layout(location=4) in vec4 aMat;
uniform mat4 uVP, uModel; uniform float uTime, uFlutter;
void main() {
  vec3 p = aPos; float kind = aMat.w * 255.;
  if (kind > 3.5 && kind < 4.5) p.y += sin(aUv.x * 11. + uTime * 19.) * aMat.z * uFlutter;
  gl_Position = uVP * uModel * vec4(p, 1.);
}`;
const FS_DEPTH = `#version 300 es
precision highp float; uniform vec4 uId; out vec4 o; void main() { o = uId; }`;
// A part that has not been measured: a drawing of it, not the thing.
const FS_GHOST = `#version 300 es
precision highp float;
in vec3 vW, vN, vObj; out vec4 o;
uniform vec3 uCam, uGhost; uniform float uTime, uEnc, uHi;
void main() {
  vec3 N = normalize(vN), V = normalize(uCam - vW);
  float fres = pow(1. - abs(dot(N, V)), 2.4);
  vec3 g = abs(fract(vObj * 9. - .5) - .5) / fwidth(vObj * 9.);
  float line = clamp(1.15 - min(min(g.x, g.y), g.z), 0., 1.);
  float dash = step(.5, fract((vObj.x + vObj.y + vObj.z) * 14. - uTime * .35));
  float a = .035 + .62 * fres + .2 * line * (.55 + .45 * dash) + uHi * .2;
  o = vec4(uGhost * (1.2 + uHi) * uEnc, clamp(a, 0., .92));
}`;
const FS_GLASS = `#version 300 es
precision highp float;
in vec3 vW, vN; out vec4 o;
uniform vec3 uCam; uniform float uEnc, uHi; uniform vec3 uAccent;
${GLSL_ENV}
void main() {
  vec3 N = normalize(vN), V = normalize(uCam - vW);
  float nv = abs(dot(N, V)), F = .04 + .96 * pow(1. - nv, 5.);
  vec3 R = reflect(-V, N * sign(dot(N, V)));
  vec3 c = env(R, .03) * (F + .035) + uAccent * uHi * .5 * pow(1. - nv, 2.);
  float a = clamp(F * 1.1 + dot(c, vec3(.3)) * .5 + .03, 0., 1.);
  o = vec4(c / max(a, 1e-3) * uEnc, a);
}`;
const VS_PART = `#version 300 es
layout(location=0) in vec3 aPos; layout(location=1) in float aSize; layout(location=2) in vec4 aCol;
uniform mat4 uVP; uniform float uPx; out vec4 vCol;
void main() { gl_Position = uVP * vec4(aPos, 1.); gl_PointSize = aSize * uPx / gl_Position.w; vCol = aCol; }`;
const FS_PART = `#version 300 es
precision highp float; in vec4 vCol; out vec4 o; uniform float uEnc, uSoft;
void main() {
  float r = length(gl_PointCoord - .5) * 2., a = 1. - smoothstep(uSoft, 1., r);
  o = vec4(vCol.rgb * uEnc, vCol.a * a);
}`;
const VS_QUAD = `#version 300 es
out vec2 vUv; void main() { vUv = vec2(float((gl_VertexID << 1) & 2), float(gl_VertexID & 2)); gl_Position = vec4(vUv * 2. - 1., 0., 1.); }`;
// The shadow the plinth casts on the page.
const VS_FLOOR = `#version 300 es
uniform mat4 uVP; out vec2 vP;
void main() { vec2 q = vec2(float((gl_VertexID << 1) & 2), float(gl_VertexID & 2)) * 2. - 1.; vP = vec2(.2, .125) + q * vec2(4.6, 3.4); gl_Position = uVP * vec4(vP.x, -.3, vP.y, 1.); }`;
const FS_FLOOR = `#version 300 es
precision highp float; in vec2 vP; out vec4 o; uniform float uStr;
void main() {
  vec2 q = abs(vP - vec2(.32, .02)) - vec2(2.45, 1.45);
  float d = length(max(q, 0.)) + min(max(q.x, q.y), 0.);
  o = vec4(0., 0., 0., uStr * pow(1. - smoothstep(-.5, 1.25, d), 1.6));
}`;
const FS_DOWN = `#version 300 es
precision highp float; in vec2 vUv; out vec4 o; uniform sampler2D uTex; uniform vec2 uTexel; uniform float uThr;
void main() {
  vec3 c = (texture(uTex, vUv + uTexel * vec2(-1, -1)).rgb + texture(uTex, vUv + uTexel * vec2(1, -1)).rgb
          + texture(uTex, vUv + uTexel * vec2(-1, 1)).rgb + texture(uTex, vUv + uTexel * vec2(1, 1)).rgb) * .25;
  if (uThr > 0.) { float l = max(c.r, max(c.g, c.b)); c *= max(0., l - uThr) / max(l, 1e-4); }
  o = vec4(c, 1.);
}`;
const FS_UP = `#version 300 es
precision highp float; in vec2 vUv; out vec4 o; uniform sampler2D uTex; uniform vec2 uTexel;
void main() {
  vec3 c = texture(uTex, vUv).rgb * 4.;
  c += (texture(uTex, vUv + uTexel * vec2(1, 0)).rgb + texture(uTex, vUv + uTexel * vec2(-1, 0)).rgb + texture(uTex, vUv + uTexel * vec2(0, 1)).rgb + texture(uTex, vUv + uTexel * vec2(0, -1)).rgb) * 2.;
  c += texture(uTex, vUv + uTexel * vec2(1, 1)).rgb + texture(uTex, vUv + uTexel * vec2(-1, 1)).rgb + texture(uTex, vUv + uTexel * vec2(1, -1)).rgb + texture(uTex, vUv + uTexel * vec2(-1, -1)).rgb;
  o = vec4(c / 16., 1.);
}`;
// Bloom, tone mapping and the hand-over to the page. The canvas is transparent: what leaves
// here is premultiplied, so the machine sits on whatever the card behind it looks like.
const FS_FINAL = `#version 300 es
precision highp float; in vec2 vUv; out vec4 o; uniform sampler2D uTex, uBloom; uniform float uEnc, uBloomStr;
float ign(vec2 p) { return fract(52.9829189 * fract(dot(p, vec2(.06711056, .00583715)))); }
vec3 aces(vec3 x) { return clamp(x * (2.51 * x + .03) / (x * (2.43 * x + .59) + .14), 0., 1.); }
void main() {
  vec4 c = texture(uTex, vUv) / vec4(vec3(uEnc), 1.);
  vec3 b = texture(uBloom, vUv).rgb / uEnc * uBloomStr, glow = aces(b);
  float a = clamp(c.a + max(glow.r, max(glow.g, glow.b)) * .9, 0., 1.);
  vec3 col = pow(aces((c.rgb + b) / max(a, 1e-3)), vec3(1. / 2.2)) + (ign(gl_FragCoord.xy) - .5) / 255.;
  o = vec4(col * a, a);
}`;

function program(gl, vs, fs) {
  const p = gl.createProgram();
  for (const [type, src] of [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]]) {
    const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error('shader: ' + gl.getShaderInfoLog(s));
    gl.attachShader(p, s);
  }
  gl.linkProgram(p);
  if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error('link: ' + gl.getProgramInfoLog(p));
  const loc = {}, u = (n) => (n in loc ? loc[n] : (loc[n] = gl.getUniformLocation(p, n)));
  return {
    p, use() { gl.useProgram(p); return this; },
    f(n, ...v) { const l = u(n); if (l) gl['uniform' + v.length + 'f'](l, ...v); return this; },
    v(n, a) { const l = u(n); if (l) gl['uniform' + a.length + 'fv'](l, a); return this; },
    m(n, a) { const l = u(n); if (l) gl.uniformMatrix4fv(l, false, a); return this; },
    i(n, x) { const l = u(n); if (l) gl.uniform1i(l, x); return this; },
  };
}

// ---------- what is written on the dial, the tag, the nameplate and the level scale ----------
function drawAtlas(cv, meta) {
  const x = cv.getContext('2d'), ink = '#2b1d0a';
  const sans = '-apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif';
  const spaced = (s, cx, y, gap) => {
    const ws = [...s].map((ch) => x.measureText(ch).width); let px = cx - (ws.reduce((a, b) => a + b, 0) + gap * (s.length - 1)) / 2;
    x.textAlign = 'left'; [...s].forEach((ch, i) => { x.fillText(ch, px, y); px += ws[i] + gap; }); x.textAlign = 'center';
  };
  x.fillStyle = '#fff'; x.fillRect(0, 0, 1024, 1024); x.textAlign = 'center';
  // the gauge dial: green, amber and red arcs that match ok / attention / critical
  x.save(); x.translate(256, 256); x.fillStyle = '#f3efe3'; x.fillRect(-256, -256, 512, 512);
  const band = (a0, a1, col) => { x.strokeStyle = col; x.lineWidth = 30; x.beginPath(); x.arc(0, 0, 184, (a0 - 90) * PI / 180, (a1 - 90) * PI / 180); x.stroke(); };
  band(-125, -15, '#2f9e44'); band(-15, 50, '#f0a30a'); band(50, 125, '#d03b3b');
  x.strokeStyle = '#1c1a17';
  for (let i = 0; i <= 20; i++) {
    const a = (-125 + i * 12.5 - 90) * PI / 180, big = i % 2 === 0, r0 = big ? 204 : 216;
    x.lineWidth = big ? 5 : 2.5; x.beginPath(); x.moveTo(Math.cos(a) * r0, Math.sin(a) * r0); x.lineTo(Math.cos(a) * 240, Math.sin(a) * 240); x.stroke();
  }
  x.fillStyle = '#1c1a17'; x.font = `700 30px ${sans}`; spaced('FORECAST', 0, 104, 5);
  x.fillStyle = '#6b665c'; x.font = `500 19px ${sans}`; x.fillText('time to trouble', 0, 134);
  x.restore();
  // the inspection tag
  x.fillStyle = ink; x.font = `800 74px ${sans}`; spaced('TLS', 640, 150, 6);
  x.font = `700 19px ${sans}`; spaced('CERTIFICATES', 640, 192, 3);
  x.fillRect(560, 214, 160, 3);
  x.font = `600 17px ${sans}`; spaced('INSPECTED', 640, 250, 4);
  x.strokeStyle = ink; x.lineWidth = 3; x.strokeRect(532, 24, 216, 336);
  // the nameplate
  x.strokeRect(14, 524, 996, 168);
  x.font = `800 86px ${sans}`; spaced('WRENCH', 512, 610, 22);
  x.font = '600 34px ui-monospace, "SF Mono", Menlo, Consolas, monospace';
  x.fillText(String((meta && meta.host) || 'this machine').slice(0, 40), 512, 668);
  // the level scale beside the reservoir
  for (let i = 0; i <= 20; i++) x.fillRect(768 + 8, 12 + i * 24.4 - (i % 5 ? 1 : 2), i % 5 ? 22 : 46, i % 5 ? 2.5 : 5);
}

// ---------- the engine ----------
const FOV = 24 * PI / 180, TARGET = [.2, .8, .12], KEY = norm3([-.5, .75, .52]);
// boxes round the plinth and round each tall part of the machine: their corners are what the
// camera keeps in the frame
const BOUNDS = [];
for (const [x0, x1, y0, y1, z0, z1] of [[-2.4, 2.8, -.3, 0, -1.475, 1.725], [-1.9, 2.3, 0, 1.42, -.2, 1.3], [-1.7, -.78, 1.4, 2.21, .2, .95],
  [-1.93, -1.77, 0, 1.95, -1.03, -.87], [-1.58, -1.42, 2, 2.42, .16, .32], [-.72, .02, 0, 1.78, -.99, -.25], [.74, 2.36, .2, 1.83, -.9, -.62]])
  for (const x of [x0, x1]) for (const y of [y0, y1]) for (const z of [z0, z1]) BOUNDS.push([x, y, z]);
const LIQ = [[.03, .5, .56], [.9, .52, .04], [.8, .05, .03]];
const LAMPS = { ok: [.06, 1.5, .16], attention: [2., 1., .03], critical: [2.4, .08, .04], unknown: [.1, .13, .2] };

function mount(container, opts = {}) {
  const canvas = document.createElement('canvas');
  canvas.style.cssText = 'position:absolute;inset:0;display:block;width:100%;height:100%;touch-action:pan-y;cursor:grab';
  canvas.setAttribute('role', 'img'); canvas.setAttribute('aria-label', 'the machine: no measurements yet');
  const gl = canvas.getContext('webgl2', { antialias: false, alpha: true, premultipliedAlpha: true, depth: false, powerPreference: 'high-performance' });
  if (!gl) return null;
  let P;
  try {
    P = { main: program(gl, VS_MAIN, FS_MAIN), depth: program(gl, VS_DEPTH, FS_DEPTH), ghost: program(gl, VS_MAIN, FS_GHOST), glass: program(gl, VS_MAIN, FS_GLASS),
      part: program(gl, VS_PART, FS_PART), floor: program(gl, VS_FLOOR, FS_FLOOR), down: program(gl, VS_QUAD, FS_DOWN), up: program(gl, VS_QUAD, FS_UP), fin: program(gl, VS_QUAD, FS_FINAL) };
  } catch (e) { if (window.console) console.warn('wrench engine: ' + e.message); return null; }
  if (getComputedStyle(container).position === 'static') container.style.position = 'relative';
  container.appendChild(canvas);
  const tip = document.createElement('div');
  tip.style.cssText = 'position:absolute;pointer-events:none;z-index:2;max-width:260px;padding:7px 10px;border-radius:8px;font-size:12.5px;line-height:1.35;'
    + 'background:var(--surface-2,#1e2024);color:var(--text,#f0efec);border:1px solid var(--line,#2a2c31);box-shadow:var(--shadow,0 8px 30px rgba(0,0,0,.4));opacity:0;transition:opacity .12s';
  container.appendChild(tip);

  const hdr = !!gl.getExtension('EXT_color_buffer_float'), ENC = hdr ? 1 : .25, CF = hdr ? gl.RGBA16F : gl.RGBA8, CT = hdr ? gl.HALF_FLOAT : gl.UNSIGNED_BYTE;
  const { objs, by } = buildMachine();
  for (const ob of objs) {
    const g = ob.geo; if (g.vao) continue;
    g.vao = gl.createVertexArray(); gl.bindVertexArray(g.vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, g.f.subarray(0, g.nv * 8), gl.STATIC_DRAW);
    [[0, 3, 0], [1, 3, 12], [2, 2, 24]].forEach(([i, n, off]) => { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, n, gl.FLOAT, false, 32, off); });
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, g.b.subarray(0, g.nv * 8), gl.STATIC_DRAW);
    [[3, 0], [4, 4]].forEach(([i, off]) => { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, 4, gl.UNSIGNED_BYTE, true, 8, off); });
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, g.ix.subarray(0, g.ni), gl.STATIC_DRAW);
    g.f = g.b = g.ix = null;
  }
  gl.bindVertexArray(null);
  const tris = objs.reduce((n, ob) => n + ob.geo.ni / 3, 0);

  const tex = (w, h, ifmt, fmt, type, filter) => {
    const t = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, ifmt, w, h, 0, fmt, type, null);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filter); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filter);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    return t;
  };
  const fbo = (color, depth) => {
    const f = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER, f);
    if (color) gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, color, 0); else { gl.drawBuffers([gl.NONE]); gl.readBuffer(gl.NONE); }
    if (depth) gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, depth, 0);
    return f;
  };
  const SH = 2048, shTex = tex(SH, SH, gl.DEPTH_COMPONENT24, gl.DEPTH_COMPONENT, gl.UNSIGNED_INT, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_COMPARE_MODE, gl.COMPARE_REF_TO_TEXTURE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_COMPARE_FUNC, gl.LEQUAL);
  const shFbo = fbo(null, shTex);
  const pickTex = tex(1, 1, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, gl.NEAREST), pickFbo = fbo(pickTex, tex(1, 1, gl.DEPTH_COMPONENT24, gl.DEPTH_COMPONENT, gl.UNSIGNED_INT, gl.NEAREST));
  const atlasCv = document.createElement('canvas'); atlasCv.width = atlasCv.height = 1024;
  const atlas = gl.createTexture();
  const paintAtlas = (meta) => {
    drawAtlas(atlasCv, meta); gl.bindTexture(gl.TEXTURE_2D, atlas);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, atlasCv); gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    const an = gl.getExtension('EXT_texture_filter_anisotropic'); if (an) gl.texParameterf(gl.TEXTURE_2D, an.TEXTURE_MAX_ANISOTROPY_EXT, 8);
  };
  paintAtlas(null);

  // per-size targets
  let W = 0, H = 0, R = null, quality = 2;
  const sized = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2) * (quality ? 1 : .7);
    let w = Math.round(canvas.clientWidth * dpr), h = Math.round(canvas.clientHeight * dpr);
    const over = w * h / 2.6e6; if (over > 1) { w = Math.round(w / Math.sqrt(over)); h = Math.round(h / Math.sqrt(over)); }
    if (w < 8 || h < 8) { W = 0; return; }
    if (w === W && h === H) return;
    if (R) { for (const t of R.tex) gl.deleteTexture(t); for (const f of R.fbo) gl.deleteFramebuffer(f); for (const r of R.rb) gl.deleteRenderbuffer(r); }
    W = w; H = h; canvas.width = w; canvas.height = h;
    const depth = tex(w, h, gl.DEPTH_COMPONENT24, gl.DEPTH_COMPONENT, gl.UNSIGNED_INT, gl.NEAREST), idTex = tex(w, h, gl.RGBA8, gl.RGBA, gl.UNSIGNED_BYTE, gl.NEAREST);
    const pre = fbo(idTex, depth), color = tex(w, h, CF, gl.RGBA, CT, gl.LINEAR), resolve = fbo(color, null);
    const samples = Math.min(4, gl.getParameter(gl.MAX_SAMPLES)), rc = gl.createRenderbuffer(), rd = gl.createRenderbuffer(), ms = gl.createFramebuffer();
    gl.bindRenderbuffer(gl.RENDERBUFFER, rc); gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, CF, w, h);
    gl.bindRenderbuffer(gl.RENDERBUFFER, rd); gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, gl.DEPTH_COMPONENT24, w, h);
    gl.bindFramebuffer(gl.FRAMEBUFFER, ms);
    gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.RENDERBUFFER, rc); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, rd);
    const bloom = []; let bw = w, bh = h;
    for (let i = 0; i < 5; i++) { bw = Math.max(2, bw >> 1); bh = Math.max(2, bh >> 1); const t = tex(bw, bh, CF, gl.RGBA, CT, gl.LINEAR); bloom.push({ t, f: fbo(t, null), w: bw, h: bh }); }
    R = { depth, pre, color, resolve, ms, bloom, tex: [depth, idTex, color, ...bloom.map((b) => b.t)], fbo: [pre, resolve, ms, ...bloom.map((b) => b.f)], rb: [rc, rd] };
  };

  // particles: steam, smoke, sparks, drips, bubbles
  const MAXP = 900, pbuf = new Float32Array(MAXP * 8), parts = [], pvao = gl.createVertexArray(), pvb = gl.createBuffer();
  gl.bindVertexArray(pvao); gl.bindBuffer(gl.ARRAY_BUFFER, pvb); gl.bufferData(gl.ARRAY_BUFFER, pbuf.byteLength, gl.DYNAMIC_DRAW);
  [[0, 3, 0], [1, 1, 12], [2, 4, 16]].forEach(([i, n, off]) => { gl.enableVertexAttribArray(i); gl.vertexAttribPointer(i, n, gl.FLOAT, false, 32, off); });
  gl.bindVertexArray(null);
  const rnd = (a = 1, b) => (b === undefined ? Math.random() * a : a + Math.random() * (b - a));
  const emit = (kind, p, v, life, size, col, grow = 0) => { if (parts.length < MAXP) parts.push({ kind, p: p.slice(), v, life, age: 0, size, col, grow }); };

  // ---------- state ----------
  const S = { t: 0, h: {}, tgt: {}, known: {}, info: {}, hi: {}, o: 1, oT: 1, state: 'unknown', data: false, th: .6, w: 0, fth: 0, fw: 0, wob: 0, slip: 0, off: false,
    scroll: 0, gth: 0, gphi: .28, needle: -2.18, needleV: 0, tag: [0, 0, 0, 0], level: .36, amp: 0, hover: null, ext: null, light: false, meta: null, score: null };
  for (const k of KEYS) { S.h[k] = 1; S.tgt[k] = 1; S.known[k] = false; S.hi[k] = 0; }
  let seed = 7; const srand = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const bolts = objs.filter((o) => o.bolt !== undefined), panels = objs.filter((o) => o.panel !== undefined);
  const rank = bolts.map((_, i) => i); for (let i = rank.length - 1; i > 0; i--) { const j = Math.floor(srand() * (i + 1)); [rank[i], rank[j]] = [rank[j], rank[i]]; }
  bolts.forEach((b, i) => { b.rank = rank[i]; b.r = [srand(), srand() * 2 - 1, srand() * 2 - 1, srand() * TAU]; b.q = 0; b.a = 0; });
  panels.forEach((p) => { p.ang = 0; p.av = 0; p.q = 0; });
  const cam = { t: 0, yaw: .3, pitch: .34, dyaw: 0, dpitch: 0, drag: null, touched: -99 };
  let still = opts.still ?? matchMedia('(prefers-reduced-motion: reduce)').matches;
  let dead = false, raf = 0, last = 0, onscreen = true, pick = null, slow = 0, lastTheme = -9, stroke = 0;

  function set(posture, meta) {
    const ps = (posture && posture.pillars) || [];
    for (const k of KEYS) {
      const p = ps.find((x) => x.key === k), s = p && p.score != null ? clamp(p.score / 100) : null;
      S.known[k] = s != null; S.tgt[k] = s == null ? 1 : s; S.info[k] = p || null;
    }
    S.score = posture && posture.score != null ? posture.score : null;
    S.oT = S.score == null ? 1 : S.score / 100;
    S.state = !posture || S.score == null || posture.provisional ? 'unknown' : posture.state;
    const host = meta && meta.host; if (host && (!S.meta || S.meta.host !== host)) { S.meta = { host }; paintAtlas(S.meta); }
    const first = !S.data; S.data = !!posture;
    const bad = ps.filter((p) => p.score != null && p.state !== 'ok').map((p) => `${p.label} ${Math.round(p.score)}`);
    canvas.setAttribute('aria-label', S.score == null ? 'the machine: no measurements yet'
      : `the machine: health ${Math.round(S.score)} of 100` + (bad.length ? `; needs attention: ${bad.join(', ')}` : '; every measured part is sound'));
    if (still || (first && opts.snap)) settle();
    kick();
  }

  // ---------- simulation ----------
  function step(dt) {
    S.t += dt;
    const t = S.t, h = S.h, kn = S.known, e = 1 - Math.exp(-dt * 1.4);
    for (const k of KEYS) { h[k] += (S.tgt[k] - h[k]) * e; S.hi[k] += ((S.hover === k || S.ext === k ? 1 : 0) - S.hi[k]) * (1 - Math.exp(-dt * 10)); }
    S.o += (S.oT - S.o) * e;
    const bad = S.data ? 1 - S.o : 0;
    S.amp = Math.pow(clamp((bad - .15) / .6), 1.5) * .009;

    // patrol → the crank: slower, then hitching, then stalled
    const hp = h.patrol, hitch = kn.patrol ? clamp(1 - hp / .8) : 0;
    let w = kn.patrol ? 2.3 * (1 - .78 * hitch) : .45;
    if (hitch > 0) w *= 1 - .93 * hitch * Math.pow(Math.max(0, Math.sin(t * 1.9 + 1.7 * Math.sin(t * .63))), 4);
    if (kn.patrol && hp < .1) w = 0;
    S.w += (w - S.w) * (1 - Math.exp(-dt * 4)); S.th += S.w * dt + (w ? 0 : Math.sin(t * 7) * .0005);
    S.gth += S.w * 3.4 * dt; S.gphi += (.28 + .7 * clamp(S.w / 2.3) - S.gphi) * (1 - Math.exp(-dt * 3.5));

    // backups → the belt and the flywheel
    const hb = h.backups;
    S.off = kn.backups && hb < .6; S.slip = kn.backups ? clamp((.8 - hb) / .2) * .55 : 0; S.wob = kn.backups ? clamp((.85 - hb) / .5) * .045 : 0;
    S.fw += ((S.off ? 0 : S.w * .51 * (1 - S.slip)) - S.fw) * (1 - Math.exp(-dt * (S.off ? .3 : 1.4))); S.fth += S.fw * dt;
    if (!S.off) S.scroll = (S.scroll + S.w * .156 * 2.6 * dt) % 1;

    // forecast → the needle, on a spring so it settles like a real one
    const hf = h.forecast, deg = !kn.forecast ? -125 : hf >= .8 ? lerp(-15, -110, (hf - .8) / .2) : hf >= .6 ? lerp(50, -15, (hf - .6) / .2) : lerp(118, 50, hf / .6);
    const want = deg * PI / 180 + (kn.forecast ? Math.sin(t * 23) * .014 * (1 - hf) : 0);
    S.needleV += ((want - S.needle) * 70 - S.needleV * 7.5) * dt; S.needle += S.needleV * dt;

    // capacity → the level in the glass
    S.level = lerp(.36, 1, Math.pow(1 - (kn.capacity ? h.capacity : 1), .8));

    // certificates → the tag swings on its wire
    const g = S.tag, drive = Math.sin(t * .83) * .5 + Math.sin(t * 1.37 + 1) * .3 + S.amp * 260 * Math.sin(t * 9.1);
    g[1] += (-g[0] * 30 - g[1] * .9 + drive * .9) * dt; g[0] += g[1] * dt;
    g[3] += (-g[2] * 34 - g[3] * 1.1 + Math.sin(t * 1.1 + 2) * .5) * dt; g[2] += g[3] * dt;

    // compliance → bolts back out in a fixed order, then drop
    const fc = kn.compliance ? 1 - h.compliance : 0, nb = bolts.length;
    for (const b of bolts) {
      const gone = fc * nb * .55 > b.rank + .5;
      b.a += (clamp(fc * nb * 1.15 - b.rank) - b.a) * (1 - Math.exp(-dt * 5));
      b.q = clamp(b.q + (gone ? dt * 2.2 : -dt * 3));
    }
    // security → panels work loose, hang by a corner, fall away
    const fs = kn.security ? 1 - h.security : 0;
    for (const p of panels) {
      const sev = clamp((fs - [.07, .24, .41, .57, .74][p.panel]) / .22, 0, 1.2), hang = Math.atan2(p.w / 2 - .04, p.h / 2 - .04);
      let want2 = sev < .02 ? 0 : sev < .45 ? .012 + .06 * sev / .45 : lerp(.07, p.side ? hang : .5, sstep(.45, .9, sev));
      if (sev > .02) want2 += Math.sin(t * (2.1 + p.panel * .37) + p.panel) * (.012 + S.amp * 3) + S.amp * 2.5 * Math.sin(t * 31 + p.panel);
      p.av += ((want2 - p.ang) * 46 - p.av * 2.6) * dt; p.ang += p.av * dt;
      p.q = clamp(p.q + (sev >= .9 ? dt * 1.3 : -dt * 3));
    }

    // ---- particles ----
    const lightSteam = S.light ? [.5, .5, .52, .22] : [.9, .92, .95, .2];
    if (Math.floor(S.th / PI) !== stroke) {
      stroke = Math.floor(S.th / PI);
      if (S.w > .4) for (let i = 0; i < 5; i++) emit(4, [STACK[0] + rnd(-.02, .02), STACK[1], STACK[2] + rnd(-.02, .02)], [rnd(-.04, .04), rnd(.3, .46), rnd(-.04, .04)], rnd(1, 1.6), rnd(.09, .14), lightSteam, .2);
    }
    if (bad > .22 && Math.random() < dt * 16 * sstep(.22, .7, bad)) {
      const src = Math.random() < .6 ? [rnd(GB.x0 + .1, GB.x1 - .1), GB.y1 - .1, rnd(GB.z0 + .1, GB.z1 - .1)] : [CX + rnd(-.05, .05), AY + .2, .47];
      const d = S.light ? .16 : .05; emit(0, src, [rnd(-.06, .06), rnd(.25, .45), rnd(-.06, .06)], rnd(1.6, 2.8), rnd(.12, .2), [d, d, d * 1.05, rnd(.2, .34)], .3);
    }
    if (bad > .3 && S.w > .2 && Math.random() < dt * 2.4 * sstep(.3, .75, bad)) {
      const n = 6 + Math.floor(rnd(10));
      for (let i = 0; i < n; i++) emit(1, [1.0, AY + rnd(-.03, .03), .3], [rnd(-1.5, .4), rnd(.2, 2.2), rnd(-.4, 1.3)], rnd(.35, .9), rnd(.012, .022), [9, rnd(3.5, 6), rnd(.8, 1.6), 1]);
    }
    const hc = kn.capacity ? h.capacity : 1, top = BY + .2 + S.level * 1.17;
    if (kn.capacity && Math.random() < dt * (2.5 + 16 * (1 - hc))) {
      const a = rnd(TAU), r = rnd(.21); emit(3, [RX + r * Math.cos(a), BY + .22, RZ + r * Math.sin(a)], [0, rnd(.18, .4), 0], 9, rnd(.012, .026), [1.6, 1.8, 1.9, .5]);
    }
    if (kn.capacity && hc < .4 && Math.random() < dt * 10 * sstep(.4, .1, hc)) {
      const a = rnd(.1, PI - .1); emit(2, [RX + .285 * Math.cos(a), BY + 1.4, RZ + .285 * Math.sin(a)], [rnd(-.05, .05), -.1, rnd(.02, .12)], 3, rnd(.018, .03), [.8, .08, .04, .9]);
    }
    for (let i = parts.length - 1; i >= 0; i--) {
      const p = parts[i]; p.age += dt;
      if (p.kind === 1) { p.v[1] -= 4.6 * dt; if (p.p[1] < BY + .01 && p.v[1] < 0) { p.v[1] *= -.35; p.v[0] *= .6; p.v[2] *= .6; } }
      else if (p.kind === 2) p.v[1] -= 5 * dt;
      else if (p.kind !== 3) { const k = 1 - .5 * dt; p.v[0] = p.v[0] * k + .04 * dt; p.v[2] *= k; p.v[1] = p.v[1] * (1 - .25 * dt); p.size += p.grow * dt; }
      p.p[0] += p.v[0] * dt; p.p[1] += p.v[1] * dt; p.p[2] += p.v[2] * dt;
      if (p.age > p.life || (p.kind === 3 && p.p[1] > top - .01) || (p.kind === 2 && p.p[1] < BY)) parts.splice(i, 1);
    }
  }
  function settle() {
    for (const k of KEYS) S.h[k] = S.tgt[k];
    S.o = S.oT;
    for (let i = 0; i < 240; i++) step(1 / 30);
  }

  // ---------- where every part is, this frame ----------
  const IDENT = mIdent(), mix3 = (a, b, t) => [lerp(a[0], b[0], t), lerp(a[1], b[1], t), lerp(a[2], b[2], t)];
  function pose() {
    const t = S.t, sh = S.amp > 1e-5 ? mTrans(S.amp * Math.sin(t * 53), S.amp * .6 * Math.sin(t * 67 + 1.3), 0) : null;
    const put = (ob, m) => { ob.model = ob.shake && sh ? (m ? mMul(sh, m) : sh) : (m || IDENT); };
    for (const ob of objs) put(ob, null);
    const px = CR * Math.cos(S.th), py = CR * Math.sin(S.th), xh = CX + px - Math.sqrt(RL * RL - py * py);
    put(by.crank, mChain(mTrans(CX, AY, 0), mRotZ(S.th)));
    put(by.crosshead, mTrans(xh, AY, 0));
    put(by.rod, mChain(mTrans(xh, AY, 0), mRotZ(Math.atan2(py, CX + px - xh))));
    put(by.flywheel, mChain(mTrans(FX, FY, 0), mRotZ(S.fth), mRotX(S.wob)));
    const t1 = PI + PI / 24 - S.th, a2 = Math.atan2(G3[1] - G1[1], G3[0] - G1[0]), t3 = a2 + PI + PI / 18 - (t1 - a2) * 8 / 18;
    const a3 = Math.atan2(G4[1] - G3[1], G4[0] - G3[0]), t4 = a3 + PI + PI / 10 - (t3 - a3) * 18 / 10;
    put(by.gear1, mChain(mTrans(G1[0], G1[1], 0), mRotZ(t1)));
    put(by.gear3, mChain(mTrans(G3[0], G3[1], 0), mRotZ(t3)));
    put(by.gear4, mChain(mTrans(G4[0], G4[1], 0), mRotZ(t4)));
    put(by.needle, mChain(GAUGE, mRotY(-S.needle)));
    put(by.liquid, mChain(mTrans(RX, BY + .2, RZ), mScale(1, S.level * 1.17, 1)));
    const snapped = S.known.certificates && S.h.certificates < .6;
    put(by.tag, snapped ? mChain(mTrans(-1.3, BY + .006, 1.0), mRotY(.35), mRotX(-PI / 2)) : mChain(mTrans(...HOOK), mRotZ(S.tag[0] * 2.4), mRotX(S.tag[2] * 2)));
    by.belt.vis = !S.off; by.beltOff.vis = S.off;
    const gs = mChain(GOV, mRotY(S.gth)), ph = S.gphi, psi = Math.asin(Math.sin(ph) - .111);
    put(by.govSpin, gs); put(by.govSleeve, mChain(gs, mTrans(0, .385 - .09 * (Math.cos(ph) + Math.cos(psi)), 0)));
    for (const i of [0, 1]) {
      const m = i ? mMul(gs, mRotY(PI)) : gs;
      put(by['govArm' + i], mChain(m, mTrans(.02, .385, 0), mRotZ(ph)));
      put(by['govLink' + i], mChain(m, mTrans(.02 + .09 * Math.sin(ph), .385 - .09 * Math.cos(ph), 0), mRotZ(-psi)));
    }
    for (const b of bolts) {
      const s = b.size, a = b.a, r = b.r;
      b.vis = b.q < 1;
      put(b, mChain(b.seat, mTrans(0, a * (.7 + .9 * r[0]) * s + b.q * b.q * .3, 0), mRotX(a * r[1] * .2), mRotZ(a * r[2] * .2), mRotY(r[3] + a * 2)));
    }
    for (const p of panels) {
      const q = p.q; p.vis = q < .88;
      if (p.side) {
        const ax = p.side * (p.w / 2 - .04), ay = p.h / 2 - .04;
        put(p, mChain(p.seat, mTrans(0, -q * q * 1.3, q * .3), mTrans(ax, ay, 0), mRotZ(p.side * (p.ang + q * .8)), mTrans(-ax, -ay, 0)));
      } else put(p, mChain(p.seat, mTrans(0, p.h / 2, q * q * .5), mRotX(-(p.ang + q * 1.6)), mTrans(0, -p.h / 2, 0)));
    }
    by.port.model = by.panel3.model; by.port.vis = by.panel3.vis;
  }

  // ---------- drawing ----------
  function draw() {
    sized(); if (!W) return;
    pose();
    const now = S.t, asp = W / H, tv = Math.tan(FOV / 2);
    const yaw = cam.yaw + cam.dyaw, pitch = clamp(cam.pitch + cam.dpitch, .05, 1.25);
    // Frame it: aim at the middle of what is in view and stand just far enough back to fit it all.
    const f = [Math.sin(yaw) * Math.cos(pitch), Math.sin(pitch), Math.cos(yaw) * Math.cos(pitch)], rt = [Math.cos(yaw), 0, -Math.sin(yaw)], up = cross3(f, rt);
    let aim = TARGET.slice(), dist = 12;
    for (let it = 0; it < 5; it++) {
      let x0 = 9, x1 = -9, y0 = 9, y1 = -9;
      for (const c of BOUNDS) {
        const d = [c[0] - aim[0], c[1] - aim[1], c[2] - aim[2]], z = Math.max(.5, dist - dot3(d, f)), px = dot3(d, rt) / (z * tv * asp), py = dot3(d, up) / (z * tv);
        x0 = Math.min(x0, px); x1 = Math.max(x1, px); y0 = Math.min(y0, py); y1 = Math.max(y1, py);
      }
      const cx = (x0 + x1) / 2 * dist * tv * asp, cy = (y0 + y1) / 2 * dist * tv;
      aim = [aim[0] + rt[0] * cx + up[0] * cy, aim[1] + rt[1] * cx + up[1] * cy, aim[2] + rt[2] * cx + up[2] * cy];
      dist *= Math.max(x1 - x0, y1 - y0) / 2 / .925;
    }
    const eye = [aim[0] + dist * f[0], aim[1] + dist * f[1], aim[2] + dist * f[2]];
    const view = mLook(eye, aim, [0, 1, 0]), proj = mPersp(FOV, asp, Math.max(.5, dist - 5), dist + 8), vp = mMul(proj, view);
    const lvp = mMul(mOrtho(-3.7, 3.7, -3.1, 3.1, 1, 18), mLook([TARGET[0] + KEY[0] * 9, TARGET[1] + KEY[1] * 9, TARGET[2] + KEY[2] * 9], TARGET, [0, 1, 0]));
    const solid = [], ghosts = [], glass = [], liquid = [];
    for (const ob of objs) {
      if (!ob.vis) continue;
      if (ob.pillar && !S.known[ob.pillar]) { if (ob.pass !== 'liquid') ghosts.push(ob); }
      else (ob.pass === 'solid' ? solid : ob.pass === 'glass' ? glass : liquid).push(ob);
    }
    const flutter = S.slip * .024, L = S.light;
    const go = (ob) => { gl.bindVertexArray(ob.geo.vao); gl.drawElements(gl.TRIANGLES, ob.geo.ni, gl.UNSIGNED_INT, 0); };
    const alpha = () => gl.blendFuncSeparate(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA, gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    const room = (p) => p.v('uKey', KEY).v('uKeyCol', [1, .96, .9]).v('uZen', L ? [.5, .51, .53] : [.11, .12, .14]).v('uHor', L ? [.36, .36, .37] : [.055, .06, .07])
      .v('uGnd', L ? [.2, .18, .16] : [.04, .034, .03]).f('uStrip', L ? 1.15 : 1);
    const scene = (p) => room(p.use()).m('uVP', vp).m('uView', view).m('uShadow', lvp).v('uCam', eye).f('uTime', now).f('uEnc', ENC).v('uAccent', [.05, .26, .85]);

    gl.enable(gl.DEPTH_TEST); gl.depthFunc(gl.LEQUAL); gl.depthMask(true); gl.disable(gl.BLEND); gl.disable(gl.CULL_FACE);
    // 1 · what the key light can see
    gl.bindFramebuffer(gl.FRAMEBUFFER, shFbo); gl.viewport(0, 0, SH, SH); gl.clear(gl.DEPTH_BUFFER_BIT);
    gl.enable(gl.POLYGON_OFFSET_FILL); gl.polygonOffset(1.5, 3);
    P.depth.use().m('uVP', lvp).f('uTime', now).f('uFlutter', flutter).f('uId', 0, 0, 0, 1);
    for (const ob of solid) { P.depth.m('uModel', ob.model); go(ob); }
    gl.disable(gl.POLYGON_OFFSET_FILL);
    // 2 · depth, for the shading in the gaps
    gl.bindFramebuffer(gl.FRAMEBUFFER, R.pre); gl.viewport(0, 0, W, H); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    P.depth.m('uVP', vp);
    for (const ob of solid) { P.depth.m('uModel', ob.model); go(ob); }
    // 3 · the machine
    gl.bindFramebuffer(gl.FRAMEBUFFER, R.ms); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
    gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, shTex); gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, R.depth);
    gl.activeTexture(gl.TEXTURE2); gl.bindTexture(gl.TEXTURE_2D, atlas);
    const crit = (k) => S.known[k] && S.h[k] < .6, rust = S.known.vulnerabilities ? Math.pow(clamp(1 - S.h.vulnerabilities), 1.15) : 0;
    const hc = S.known.capacity ? S.h.capacity : 1, lq = hc >= .6 ? mix3(LIQ[1], LIQ[0], sstep(.6, .85, hc)) : mix3(LIQ[2], LIQ[1], sstep(.3, .6, hc));
    const lamp = LAMPS[S.state] || LAMPS.unknown, pulse = S.state === 'critical' ? .55 + .45 * Math.sin(now * 5.5) : 1, heat = .42 + .16 * Math.sin(now * 2.3);
    scene(P.main).f('uAo', quality > 1 ? 1 : 0).v('uProj', [proj[0], proj[5], proj[10], proj[14]]).f('uInv', 1 / W, 1 / H).i('uShTex', 0).i('uDepth', 1).i('uAtlas', 2)
      .v('uLamp', lamp.map((c) => c * pulse)).v('uLiquid', lq).f('uFlutter', flutter).f('uScroll', S.scroll).f('uAlpha', 1);
    for (const ob of solid) {
      const k = ob.pillar, tarn = k === 'certificates' ? sstep(.95, .45, S.h[k]) * .85 : 0;
      P.main.m('uModel', ob.model).f('uHi', k ? S.hi[k] : 0).f('uHeat', k && crit(k) ? heat : 0).f('uCorr', ob.corr ? Math.max(rust, tarn) : 0);
      go(ob);
    }
    // 4 · the shadow under the plinth, then everything you can see through
    gl.enable(gl.BLEND); alpha(); gl.depthMask(false);
    gl.bindVertexArray(null); P.floor.use().m('uVP', vp).f('uStr', L ? .3 : .6); gl.drawArrays(gl.TRIANGLES, 0, 3);
    if (ghosts.length) {
      scene(P.ghost).f('uFlutter', 0).v('uGhost', L ? [.03, .2, .62] : [.3, .6, 1]);
      for (const ob of ghosts) { P.ghost.m('uModel', ob.model).f('uHi', S.hi[ob.pillar]); go(ob); }
    }
    const groups = [[], [], []], start = []; let n = 0;
    for (const p of parts) groups[p.kind === 3 ? 0 : p.kind === 1 ? 2 : 1].push(p);
    for (const gp of groups) {
      start.push(n);
      for (const p of gp) {
        const f = p.age / p.life, fade = p.kind === 1 ? 1 - f * f : p.kind === 2 || p.kind === 3 ? 1 : Math.min(1, p.age * 5) * Math.pow(1 - f, 1.3);
        pbuf.set([p.p[0], p.p[1], p.p[2], p.size, p.col[0], p.col[1], p.col[2], p.col[3] * fade], n * 8); n++;
      }
    }
    start.push(n);
    gl.bindBuffer(gl.ARRAY_BUFFER, pvb); gl.bufferSubData(gl.ARRAY_BUFFER, 0, pbuf.subarray(0, n * 8));
    const points = (i, soft, add) => {
      if (start[i + 1] === start[i]) return;
      if (add) gl.blendFuncSeparate(gl.SRC_ALPHA, gl.ONE, gl.ONE, gl.ONE); else alpha();
      P.part.use().m('uVP', vp).f('uPx', H * proj[5] / 2).f('uEnc', ENC).f('uSoft', soft);
      gl.bindVertexArray(pvao); gl.drawArrays(gl.POINTS, start[i], start[i + 1] - start[i]);
    };
    points(0, .2, true);
    if (liquid.length) {
      alpha(); gl.depthMask(true); P.main.use().f('uAlpha', .86).f('uHeat', 0).f('uCorr', 0).f('uHi', S.hi.capacity);
      for (const ob of liquid) { P.main.m('uModel', ob.model); go(ob); }
      gl.depthMask(false);
    }
    if (glass.length) {
      alpha(); scene(P.glass).f('uFlutter', 0);
      for (const ob of glass) { P.glass.m('uModel', ob.model).f('uHi', S.hi[ob.pillar] || 0); go(ob); }
    }
    points(1, 0, false); points(2, .15, true);
    // 5 · bloom, tone mapping, and out to the page
    gl.depthMask(true); gl.disable(gl.BLEND); gl.disable(gl.DEPTH_TEST);
    gl.bindFramebuffer(gl.READ_FRAMEBUFFER, R.ms); gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, R.resolve);
    gl.blitFramebuffer(0, 0, W, H, 0, 0, W, H, gl.COLOR_BUFFER_BIT, gl.NEAREST);
    gl.bindVertexArray(null); gl.activeTexture(gl.TEXTURE0);
    let src = R.color, sw = W, shh = H;
    P.down.use().i('uTex', 0);
    R.bloom.forEach((b, i) => {
      gl.bindFramebuffer(gl.FRAMEBUFFER, b.f); gl.viewport(0, 0, b.w, b.h); gl.bindTexture(gl.TEXTURE_2D, src);
      P.down.f('uTexel', 1 / sw, 1 / shh).f('uThr', i ? 0 : 1.5 * ENC); gl.drawArrays(gl.TRIANGLES, 0, 3);
      src = b.t; sw = b.w; shh = b.h;
    });
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE); P.up.use().i('uTex', 0);
    for (let i = R.bloom.length - 1; i > 0; i--) {
      const s = R.bloom[i], d = R.bloom[i - 1];
      gl.bindFramebuffer(gl.FRAMEBUFFER, d.f); gl.viewport(0, 0, d.w, d.h); gl.bindTexture(gl.TEXTURE_2D, s.t);
      P.up.f('uTexel', 1 / s.w, 1 / s.h); gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
    gl.disable(gl.BLEND);
    gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.viewport(0, 0, W, H);
    gl.bindTexture(gl.TEXTURE_2D, R.color); gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, R.bloom[0].t);
    P.fin.use().i('uTex', 0).i('uBloom', 1).f('uEnc', ENC).f('uBloomStr', .4); gl.drawArrays(gl.TRIANGLES, 0, 3);

    // which part is under the pointer: draw one pixel of the scene with a part number as its colour
    if (pick) {
      const nx = pick[0] / canvas.clientWidth * 2 - 1, ny = 1 - pick[1] / canvas.clientHeight * 2, click = pick[2]; pick = null;
      gl.enable(gl.DEPTH_TEST); gl.bindFramebuffer(gl.FRAMEBUFFER, pickFbo); gl.viewport(0, 0, 1, 1); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
      P.depth.use().m('uVP', mChain(mScale(W, H, 1), mTrans(-nx, -ny, 0), vp)).f('uFlutter', 0);
      for (const ob of objs) {
        if (!ob.vis || ob.pass === 'liquid') continue;
        P.depth.m('uModel', ob.model).f('uId', (KEYS.indexOf(ob.pillar) + 1) / 255, 0, 0, 1); go(ob);
      }
      const px = new Uint8Array(4); gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      gl.bindFramebuffer(gl.FRAMEBUFFER, null);
      hover(px[0] ? KEYS[px[0] - 1] : null);
      if (click && S.hover && opts.onPick) opts.onPick(S.hover);
    }
  }

  // ---------- pointer, tooltip, lifecycle ----------
  let tipAt = [0, 0];
  function hover(k) {
    if (k !== S.hover) { S.hover = k; canvas.style.cursor = k ? 'pointer' : cam.drag ? 'grabbing' : 'grab'; if (opts.onHover) opts.onHover(k); }
    const p = k && S.info[k];
    if (!k) { tip.style.opacity = 0; return; }
    tip.textContent = '';
    const b = document.createElement('b'); b.textContent = (p ? p.label : k[0].toUpperCase() + k.slice(1)) + (p && p.score != null ? ' · ' + Math.round(p.score) : ' · not measured');
    const d = document.createElement('div'); d.style.cssText = 'color:var(--text-2,#c3c2b7);margin-top:2px'; d.textContent = p ? p.detail || '' : 'Run a patrol to measure this part.';
    tip.append(b, d);
    const cw = container.clientWidth, x = clamp(tipAt[0] + 16, 6, Math.max(6, cw - 270)), y = Math.max(6, tipAt[1] - 12 - tip.offsetHeight);
    tip.style.left = x + 'px'; tip.style.top = y + 'px'; tip.style.opacity = 1;
  }
  function theme() { const c = (getComputedStyle(container).color.match(/[\d.]+/g) || [240, 240, 240]).map(Number); S.light = c[0] * .299 + c[1] * .587 + c[2] * .114 < 128; }
  function frame(ms) {
    raf = 0; if (dead) return;
    const t = ms / 1000, gap = last ? t - last : 1 / 60, dt = clamp(gap, 0, .05); last = t;
    // a computer that cannot keep up gets a cheaper picture, and in the end a still one
    if (!still && opts.still !== false) {
      slow = gap > 1 / 24 ? slow + Math.min(gap, .5) * (gap > .2 ? 2.5 : 1) : Math.max(0, slow - gap * 2);
      if (slow > 3) { slow = 0; if (quality) quality--; else { still = true; settle(); } }
    }
    if (t - lastTheme > .6) { lastTheme = t; theme(); }
    if (!still) {
      step(dt); cam.t += dt; cam.yaw = .3 + .36 * Math.sin(cam.t * .17);
      if (!cam.drag && S.t - cam.touched > 2.5) { const k = Math.exp(-dt * 1.4); cam.dyaw *= k; cam.dpitch *= k; }
    } else for (const k of KEYS) S.hi[k] = S.hover === k || S.ext === k ? 1 : 0;
    try { draw(); } catch (e) { dead = true; if (window.console) console.warn('wrench engine: ' + e.message); if (opts.onFail) opts.onFail(e); return; }
    if (!still && onscreen && !document.hidden) raf = requestAnimationFrame(frame);
  }
  function kick() { if (!raf && !dead) { last = 0; raf = requestAnimationFrame(frame); } }

  const offs = [], on = (el, ev, fn) => { el.addEventListener(ev, fn); offs.push(() => el.removeEventListener(ev, fn)); };
  const at = (e) => { const r = canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  on(canvas, 'pointerdown', (e) => { cam.drag = { x: e.clientX, y: e.clientY, yaw: cam.dyaw, pitch: cam.dpitch, moved: 0 }; canvas.setPointerCapture(e.pointerId); canvas.style.cursor = 'grabbing'; });
  on(canvas, 'pointermove', (e) => {
    const d = cam.drag;
    if (d) {
      const dx = e.clientX - d.x, dy = e.clientY - d.y; d.moved = Math.max(d.moved, Math.hypot(dx, dy));
      cam.dyaw = d.yaw - dx * .006; cam.dpitch = d.pitch + dy * .004; cam.touched = S.t;
      if (d.moved > 4) hover(null);
    } else { tipAt = at(e); pick = [tipAt[0], tipAt[1], false]; }
    kick();
  });
  on(canvas, 'pointerup', (e) => {
    const d = cam.drag; cam.drag = null; canvas.style.cursor = S.hover ? 'pointer' : 'grab'; cam.touched = S.t;
    if (d && d.moved < 5) { tipAt = at(e); pick = [tipAt[0], tipAt[1], true]; kick(); }
  });
  on(canvas, 'pointerleave', () => { if (!cam.drag) { pick = null; hover(null); kick(); } });
  on(canvas, 'webglcontextlost', (e) => { e.preventDefault(); dead = true; if (opts.onFail) opts.onFail(new Error('context lost')); });
  on(document, 'visibilitychange', kick);
  const io = window.IntersectionObserver ? new IntersectionObserver((es) => { onscreen = es[es.length - 1].isIntersecting; kick(); }) : null;
  if (io) io.observe(canvas);
  const ro = window.ResizeObserver ? new ResizeObserver(kick) : null;
  if (ro) ro.observe(canvas);
  const mo = window.MutationObserver ? new MutationObserver(() => { lastTheme = -9; kick(); }) : null;
  if (mo) mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class', 'style'] });
  theme(); kick();

  return {
    set, canvas, triangles: tris,
    // for the lab and for tests: move time on without drawing, and aim the camera
    advance(sec) { for (let i = 0, n = Math.ceil(sec * 30); i < n; i++) step(1 / 30); kick(); },
    look(yaw, pitch) { cam.dyaw = yaw; cam.dpitch = pitch; cam.touched = 1e9; kick(); },
    // light a pillar's part from outside — the legend beside the machine does this
    highlight(key) { S.ext = key || null; kick(); },
    destroy() {
      dead = true; cancelAnimationFrame(raf); offs.forEach((f) => f()); if (io) io.disconnect(); if (ro) ro.disconnect(); if (mo) mo.disconnect();
      const lose = gl.getExtension('WEBGL_lose_context'); if (lose) lose.loseContext();
      canvas.remove(); tip.remove();
    },
  };
}

window.WrenchEngine = { mount, KEYS };
})();
