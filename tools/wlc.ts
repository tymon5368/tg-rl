// wlc: tiny C-like -> Compact .rul generator (from wa-rl, MIT) for tg-rl (dev tool; plain Compact .rul output, no .rls).
// Supports (M1 sources compile byte-identically, the defaults keep the old behaviour):
//   - adds sys_clock(clk_id) -> SysClockGettime
//   - supports per-import region effects (`import mod::fn(arity) @r1,r2;`) so stdlib
//     imports (base64, tls, ws) carry exact func_region_effect proofs matching stdlib .rul.
//   - supports i64 regions alongside u8 regions in declarations (imports/exports).
// Output is 100% pure Compact .rul (zero .rls, zero Rust).
import fs from "node:fs";
import path from "node:path";

type Tok = { t: "id" | "num" | "str" | "p" | "eof"; v: string; line: number };

function lex(src: string, file: string): Tok[] {
  const out: Tok[] = [];
  let i = 0, line = 1;
  const P3 = ["<<=", ">>=", "&&=", "||="];
  const P2 = ["&&", "||", "==", "!=", "<=", ">=", "<<", ">>", "+=", "-=", "*=", "|=", "&=", "^=", "::", "->"];
  while (i < src.length) {
    const c = src[i];
    if (c === "\n") { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
    if (c === "/" && src[i + 1] === "*") { i += 2; while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) { if (src[i] === "\n") line++; i++; } i += 2; continue; }
    if (/[A-Za-z_]/.test(c)) { let j = i; while (j < src.length && /[A-Za-z0-9_.]/.test(src[j])) j++; out.push({ t: "id", v: src.slice(i, j), line }); i = j; continue; }
    if (/[0-9]/.test(c)) { let j = i; while (j < src.length && /[0-9A-Fa-fxX_]/.test(src[j])) j++; out.push({ t: "num", v: src.slice(i, j).replace(/_/g, ""), line }); i = j; continue; }
    if (c === '"') { let j = i + 1, s = ""; while (src[j] !== '"') { if (src[j] === "\\") { j++; const e = src[j]; s += e === "n" ? "\n" : e === "r" ? "\r" : e === "0" ? "\0" : e === "x" ? (() => { const h = src.slice(j + 1, j + 3); j += 2; return String.fromCharCode(parseInt(h, 16)); })() : e; j++; } else { s += src[j++]; } } out.push({ t: "str", v: s, line }); i = j + 1; continue; }
    if (c === "'") {
      let j = i + 1; let ch = src[j]; if (ch === "\\") { j++; const e = src[j]; ch = e === "n" ? "\n" : e === "r" ? "\r" : e === "0" ? "\0" : e === "x" ? (() => { const h = src.slice(j + 1, j + 3); j += 2; return String.fromCharCode(parseInt(h, 16)); })() : e; } j++; if (src[j] !== "'") throw new Error(`${file}:${line}: bad char literal`); out.push({ t: "num", v: String(ch.charCodeAt(0)), line }); i = j + 1; continue;
    }
    const s3 = src.slice(i, i + 3), s2 = src.slice(i, i + 2);
    if (P3.includes(s3)) { out.push({ t: "p", v: s3, line }); i += 3; continue; }
    if (P2.includes(s2)) { out.push({ t: "p", v: s2, line }); i += 2; continue; }
    out.push({ t: "p", v: c, line }); i++;
  }
  out.push({ t: "eof", v: "", line });
  return out;
}

type E =
  | { k: "num"; v: bigint }
  | { k: "id"; n: string; line: number }
  | { k: "bin"; op: string; a: E; b: E; line: number }
  | { k: "un"; op: string; a: E; line: number }
  | { k: "call"; n: string; args: E[]; line: number }
  | { k: "idx"; r: string; i: E; line: number }
  | { k: "buf"; r: string; off: E; len: E; line: number }
  | { k: "null" }
  | { k: "tern"; c: E; a: E; b: E };
type S =
  | { k: "let"; n: string; e: E; line: number }
  | { k: "asg"; n: string; op: string; e: E; line: number }
  | { k: "st"; r: string; i: E; op: string; e: E; line: number }
  | { k: "expr"; e: E }
  | { k: "if"; c: E; a: S[]; b: S[] | null }
  | { k: "while"; c: E; body: S[] }
  | { k: "for"; init: S | null; c: E | null; step: S | null; body: S[] }
  | { k: "ret"; e: E | null }
  | { k: "brk" } | { k: "cont" };

interface Fn { name: string; params: string[]; body: S[]; exported: boolean; id: number; line: number }
interface Imp { name: string; arity: number; id: number; effRegions: string[] | null }
interface Ffi { name: string; lib: string; sym: string; kinds: string[]; ret: string; id: number }
interface Region { alias: string; name: string; slot: number; elem: string; hi: number; exp: boolean }

class Parser {
  p = 0;
  consts = new Map<string, bigint>();
  mod = "";
  cap = "FFI|DIVERGE";
  regions: Region[] = [];
  imports: Imp[] = [];
  ffis: Ffi[] = [];
  datas: { name: string; hex: string }[] = [];
  fns: Fn[] = [];
  constructor(public toks: Tok[], public file: string) {}
  get t() { return this.toks[this.p]; }
  err(m: string): never { throw new Error(`${this.file}:${this.t.line}: ${m} (near '${this.t.v}')`); }
  isP(v: string) { return this.t.t === "p" && this.t.v === v; }
  isId(v: string) { return this.t.t === "id" && this.t.v === v; }
  eatP(v: string) { if (!this.isP(v)) this.err(`expected '${v}'`); this.p++; }
  eatId(): string { if (this.t.t !== "id") this.err("expected identifier"); return this.toks[this.p++].v; }
  tryP(v: string) { if (this.isP(v)) { this.p++; return true; } return false; }

  num(s: string): bigint { return BigInt(s); }
  constEval(e: E): bigint {
    switch (e.k) {
      case "num": return e.v;
      case "id": { const v = this.consts.get(e.n); if (v === undefined) throw new Error(`${this.file}: unknown const ${e.n}`); return v; }
      case "bin": { const a = this.constEval(e.a), b = this.constEval(e.b); return foldBin(e.op, a, b); }
      case "un": { const a = this.constEval(e.a); return e.op === "-" ? wrap(-a) : e.op === "~" ? wrap(~a) : a ? 0n : 1n; }
      default: throw new Error(`${this.file}: not a constant expression`);
    }
  }

  parse() {
    while (this.t.t !== "eof") this.decl();
    return this;
  }
  decl() {
    const kw = this.t.v;
    if (kw === "module") { this.p++; this.mod = this.eatId(); this.eatP(";"); return; }
    if (kw === "cap") { this.p++; let s = ""; while (!this.isP(";")) s += this.toks[this.p++].v; this.p++; this.cap = s; return; }
    if (kw === "const") { this.p++; const n = this.eatId(); this.eatP("="); const e = this.expr(); this.eatP(";"); this.consts.set(n, this.constEval(e)); return; }
    if (kw === "region") {
      this.p++; const alias = this.eatId(); const name = this.toks[this.p++].v; const slot = Number(this.num(this.toks[this.p++].v));
      const elem = this.eatId(); const hiE = this.expr(); const hi = Number(this.constEval(hiE)); const dir = this.eatId(); this.eatP(";");
      this.regions.push({ alias, name, slot, elem, hi, exp: dir === "export" }); return;
    }
    if (kw === "import") {
      this.p++; let n = this.eatId(); while (this.tryP("::")) n += "::" + this.eatId();
      this.eatP("("); const ar = Number(this.num(this.toks[this.p++].v)); this.eatP(")");
      let effRegions: string[] | null = null;
      if (this.tryP("@")) {
        effRegions = [];
        if (!this.isId("none")) {
          effRegions.push(this.eatId());
          while (this.tryP(",")) effRegions.push(this.eatId());
        } else {
          this.p++;
        }
      }
      this.eatP(";");
      this.imports.push({ name: n, arity: ar, id: -1, effRegions }); return;
    }
    if (kw === "ffi") {
      this.p++; const name = this.eatId(); const lib = this.toks[this.p++].v; const sym = this.toks[this.p++].v;
      this.eatP("("); const kinds: string[] = []; while (!this.isP(")")) { kinds.push(this.eatId()); if (!this.tryP(",")) break; } this.eatP(")");
      this.eatP("->"); const ret = this.eatId(); this.eatP(";");
      this.ffis.push({ name, lib, sym, kinds, ret, id: this.ffis.length }); return;
    }
    if (kw === "data") {
      this.p++; const name = this.eatId(); const form = this.eatId(); const s = this.toks[this.p++]; this.eatP(";");
      if (form === "hex") this.datas.push({ name, hex: s.v.replace(/\s+/g, "").toLowerCase() });
      else if (form === "str") this.datas.push({ name, hex: Buffer.from(s.v, "latin1").toString("hex") });
      else this.err("data form hex|str");
      return;
    }
    let exported = false;
    if (kw === "export") { this.p++; exported = true; }
    if (this.isId("func")) {
      this.p++; const line = this.t.line; const name = this.eatId(); this.eatP("(");
      const params: string[] = []; while (!this.isP(")")) { params.push(this.eatId()); if (!this.tryP(",")) break; } this.eatP(")");
      if (params.length > 4) this.err(`func ${name}: arity ${params.length} > 4`);
      const body = this.block(); this.fns.push({ name, params, body, exported, id: -1, line }); return;
    }
    this.err("unexpected top-level token");
  }
  block(): S[] { this.eatP("{"); const out: S[] = []; while (!this.isP("}")) out.push(this.stmt()); this.p++; return out; }
  stmt(): S {
    const line = this.t.line;
    if (this.isId("let")) { this.p++; const n = this.eatId(); this.eatP("="); const e = this.expr(); this.eatP(";"); return { k: "let", n, e, line }; }
    if (this.isId("if")) { this.p++; this.eatP("("); const c = this.expr(); this.eatP(")"); const a = this.block(); let b: S[] | null = null; if (this.isId("else")) { this.p++; b = this.isId("if") ? [this.stmt()] : this.block(); } return { k: "if", c, a, b }; }
    if (this.isId("while")) { this.p++; this.eatP("("); const c = this.expr(); this.eatP(")"); return { k: "while", c, body: this.block() }; }
    if (this.isId("for")) {
      this.p++; this.eatP("("); let init: S | null = null; if (!this.isP(";")) init = this.simple(); this.eatP(";");
      let c: E | null = null; if (!this.isP(";")) c = this.expr(); this.eatP(";");
      let step: S | null = null; if (!this.isP(")")) step = this.simple(); this.eatP(")");
      return { k: "for", init, c, step, body: this.block() };
    }
    if (this.isId("return")) { this.p++; let e: E | null = null; if (!this.isP(";")) e = this.expr(); this.eatP(";"); return { k: "ret", e }; }
    if (this.isId("break")) { this.p++; this.eatP(";"); return { k: "brk" }; }
    if (this.isId("continue")) { this.p++; this.eatP(";"); return { k: "cont" }; }
    const s = this.simple(); this.eatP(";"); return s;
  }
  simple(): S {
    const line = this.t.line;
    if (this.isId("let")) { this.p++; const n = this.eatId(); this.eatP("="); const e = this.expr(); return { k: "let", n, e, line }; }
    const e = this.expr();
    const ops = ["=", "+=", "-=", "*=", "|=", "&=", "^=", "<<=", ">>="];
    if (this.t.t === "p" && ops.includes(this.t.v)) {
      const op = this.toks[this.p++].v; const rhs = this.expr();
      if (e.k === "id") return { k: "asg", n: e.n, op, e: rhs, line };
      if (e.k === "idx") return { k: "st", r: e.r, i: e.i, op, e: rhs, line };
      this.err("bad assignment target");
    }
    return { k: "expr", e };
  }
  prec: Record<string, number> = { "||": 1, "&&": 2, "|": 3, "^": 4, "&": 5, "==": 6, "!=": 6, "<": 7, ">": 7, "<=": 7, ">=": 7, "<<": 8, ">>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10 };
  expr(): E {
    const c = this.bin(1);
    if (this.isP("?")) { this.p++; const a = this.expr(); this.eatP(":"); const b = this.expr(); return { k: "tern", c, a, b }; }
    return c;
  }
  bin(minp: number): E {
    let a = this.unary();
    while (this.t.t === "p" && this.prec[this.t.v] !== undefined && this.prec[this.t.v] >= minp) {
      const op = this.t.v, line = this.t.line; this.p++;
      const b = this.bin(this.prec[op] + 1);
      a = { k: "bin", op, a, b, line };
    }
    return a;
  }
  unary(): E {
    const line = this.t.line;
    if (this.isP("-") || this.isP("!") || this.isP("~")) { const op = this.toks[this.p++].v; const a = this.unary(); if (op === "-" && a.k === "num") return { k: "num", v: wrap(-a.v) }; return { k: "un", op, a, line }; }
    return this.postfix();
  }
  postfix(): E {
    const line = this.t.line;
    if (this.isP("@")) {
      this.p++; const r = this.eatId(); if (r === "null") return { k: "null" };
      this.eatP("("); const off = this.expr(); this.eatP(","); const len = this.expr(); this.eatP(")"); return { k: "buf", r, off, len, line };
    }
    if (this.t.t === "num") { return { k: "num", v: wrap(this.num(this.toks[this.p++].v)) }; }
    if (this.isP("(")) { this.p++; const e = this.expr(); this.eatP(")"); return e; }
    if (this.t.t === "id") {
      let n = this.eatId(); while (this.isP("::")) { this.p++; n += "::" + this.eatId(); }
      if (this.isP("(")) { this.p++; const args: E[] = []; while (!this.isP(")")) { args.push(this.expr()); if (!this.tryP(",")) break; } this.eatP(")"); return { k: "call", n, args, line }; }
      if (this.isP("[")) { this.p++; const i = this.expr(); this.eatP("]"); return { k: "idx", r: n, i, line }; }
      return { k: "id", n, line };
    }
    this.err("unexpected token in expression");
  }
}

const MASK64 = (1n << 64n) - 1n;
function wrap(v: bigint): bigint { v &= MASK64; return v >= (1n << 63n) ? v - (1n << 64n) : v; }
function foldBin(op: string, a: bigint, b: bigint): bigint {
  switch (op) {
    case "+": return wrap(a + b); case "-": return wrap(a - b); case "*": return wrap(a * b);
    case "/": return b === 0n ? 0n : wrap(a / b); case "%": return b === 0n ? 0n : wrap(a % b);
    case "&": return wrap(a & b); case "|": return wrap(a | b); case "^": return wrap(a ^ b);
    case "<<": return wrap(a << (b & 63n)); case ">>": return wrap((a & MASK64) >> (b & 63n));
    case "==": return a === b ? 1n : 0n; case "!=": return a !== b ? 1n : 0n;
    case "<": return a < b ? 1n : 0n; case ">": return a > b ? 1n : 0n; case "<=": return a <= b ? 1n : 0n; case ">=": return a >= b ? 1n : 0n;
    case "&&": return a && b ? 1n : 0n; case "||": return a || b ? 1n : 0n;
  }
  throw new Error("foldBin " + op);
}

type V = { m: false; s: string; imm?: bigint } | { m: true; s: string };
const ARITH: Record<string, string> = { "+": "Add", "-": "Sub", "*": "Mul", "/": "Div", "%": "Rem", "&": "BitAnd", "|": "BitOr", "^": "BitXor", "<<": "Shl", ">>": "ShrU" };

class FnEmit {
  lines: string[] = [];
  n = 0;
  scopes: Map<string, string>[] = [];
  nslots = 0; maxSlots = 0;
  decls: string[] = [];
  cons: { tag: string }[] = [];
  anon = 0; uid = 0;
  constructor(public P: Parser, public fn: Fn, public regs: Map<string, Region>, public fnByName: Map<string, { id: number; arity: number }>, public ffiByName: Map<string, Ffi>, public dataNames: Set<string>) {}
  err(line: number, m: string): never { throw new Error(`${this.P.file}:${line}: ${this.fn.name}: ${m}`); }
  sym(): string { return `$f${this.fn.id}_${++this.n}`; }
  out(s: string) { this.lines.push(s); }
  newLocal(name: string): string {
    const slot = this.nslots++; if (this.nslots > this.maxSlots) this.maxSlots = this.nslots;
    if (this.nslots > 64) throw new Error(`${this.P.file}: func ${this.fn.name}: >64 locals`);
    const ln = `%${name}_${slot}_${this.uid++}`;
    this.decls.push(`local ${ln} = ${slot}`);
    return ln;
  }
  pushScope() { this.scopes.push(new Map()); }
  popScope() { const s = this.scopes.pop()!; this.nslots -= s.size; }
  declare(name: string, line: number): string {
    const sc = this.scopes[this.scopes.length - 1];
    if (sc.has(name)) this.err(line, `duplicate let ${name}`);
    const ln = this.newLocal(name); sc.set(name, ln); return ln;
  }
  lookup(name: string): string | null { for (let i = this.scopes.length - 1; i >= 0; i--) { const v = this.scopes[i].get(name); if (v) return v; } return null; }
  temp(): string { const sc = this.scopes[this.scopes.length - 1]; const key = `__t${this.anon++}`; const ln = this.newLocal("t"); sc.set(key, ln); return ln; }

  compile(): string[] {
    const f = this.fn;
    this.pushScope();
    f.params.forEach((p, i) => { const sc = this.scopes[0]; const ln = `%${p}_${i}`; this.decls.push(`local ${ln} = ${i}`); sc.set(p, ln); this.nslots++; });
    this.maxSlots = this.nslots;
    this.stmts(f.body);
    this.popScope();
    const hdr = [`# func ${f.id}: ${f.name}`, `$fn_${f.id} = Func ${f.id}`];
    return [...hdr, ...this.decls, ...this.lines, "End 0", ""];
  }
  stmts(ss: S[]) { for (const s of ss) this.stmt(s); }
  scoped(ss: S[]) { this.pushScope(); this.stmts(ss); this.popScope(); }

  depthTo(tag: string): number {
    for (let i = this.cons.length - 1, d = 0; i >= 0; i--, d++) if (this.cons[i].tag === tag) return d;
    throw new Error(`${this.P.file}: ${this.fn.name}: ${tag} outside loop`);
  }
  stmt(s: S) {
    switch (s.k) {
      case "let": { const v = this.val(s.e); const ln = this.declare(s.n, s.line); this.out(`${ln} = ${v}`); return; }
      case "asg": {
        const ln = this.lookup(s.n); if (!ln) this.err(s.line, `unknown variable ${s.n}`);
        if (s.op === "=") { const v = this.val(s.e); this.out(`${ln} = ${v}`); return; }
        const bop = s.op.slice(0, -1); const v = this.val(s.e);
        this.out(`${ln} = ${ARITH[bop]} ${ln} ${v}`); return;
      }
      case "st": {
        const r = this.regs.get(s.r); if (!r) this.err(s.line, `unknown region ${s.r}`);
        const idx = this.val(s.i); let v: string;
        if (s.op === "=") v = this.val(s.e);
        else { const cur = this.load(r, idx); const rhs = this.val(s.e); const t = this.sym(); this.out(`${t} = ${ARITH[s.op.slice(0, -1)]} ${cur} ${rhs}`); v = t; }
        if (r.elem === "i64") {
          this.out(`_ = RegionStore i64x1 ${r.slot} ${idx} ${v}`);
        } else {
          const u = this.sym(); this.out(`${u} = Cast u8x1 ${v}`);
          this.out(`_ = RegionStore u8x1 ${r.slot} ${idx} ${u}`);
        }
        return;
      }
      case "expr": this.exprStmt(s.e); return;
      case "if": {
        const m = this.cond(s.c); this.out(`If ${m}`); this.cons.push({ tag: "if" });
        this.scoped(s.a);
        if (s.b) { this.out("Else"); this.scoped(s.b); }
        this.cons.pop(); this.out("End"); return;
      }
      case "while": return this.loop(null, s.c, null, s.body);
      case "for": { this.pushScope(); if (s.init) this.stmt(s.init); this.loop(null, s.c, s.step, s.body); this.popScope(); return; }
      case "ret": { const v = s.e ? this.val(s.e) : "0"; this.out(`Return ${v}`); return; }
      case "brk": this.out(`Br ${this.depthTo("break")}`); return;
      case "cont": this.out(`Br ${this.depthTo("cont")}`); return;
    }
  }
  loop(_: null, c: E | null, step: S | null, body: S[]) {
    this.out("Block"); this.cons.push({ tag: "break" });
    this.out("Loop proof=0"); this.cons.push({ tag: "loop" });
    if (c) { const m = this.cond(c); const nm = this.sym(); this.out(`${nm} = MaskNot ${m}`); this.out(`BrIf ${nm} ${this.depthTo("break")}`); }
    this.out("Block"); this.cons.push({ tag: "cont" });
    this.scoped(body);
    this.cons.pop(); this.out("End");
    if (step) this.stmt(step);
    this.out("Br 0");
    this.cons.pop(); this.out("End");
    this.cons.pop(); this.out("End");
  }
  exprStmt(e: E) {
    if (e.k === "call") { this.call(e, true); return; }
    this.val(e);
  }
  pure(e: E): boolean {
    switch (e.k) { case "num": case "id": return true; case "bin": return this.pure(e.a) && this.pure(e.b); case "un": return this.pure(e.a); default: return false; }
  }
  val(e: E): string { const v = this.ev(e); return this.toVal(v); }
  toVal(v: V): string {
    if (!v.m) return v.s;
    const t = this.temp(); this.out(`${t} = 0`); this.out(`If ${v.s}`); this.cons.push({ tag: "if" }); this.out(`${t} = 1`); this.cons.pop(); this.out("End"); return t;
  }
  cond(e: E): string {
    if (e.k === "bin" && (e.op === "&&" || e.op === "||")) {
      if (this.pure(e.a) && this.pure(e.b)) {
        const a = this.cond(e.a), b = this.cond(e.b); const t = this.sym(); this.out(`${t} = ${e.op === "&&" ? "MaskAnd" : "MaskOr"} ${a} ${b}`); return t;
      }
      const t = this.temp();
      if (e.op === "&&") {
        this.out(`${t} = 0`); const a = this.cond(e.a); this.out(`If ${a}`); this.cons.push({ tag: "if" });
        const b = this.cond(e.b); this.out(`If ${b}`); this.cons.push({ tag: "if" }); this.out(`${t} = 1`); this.cons.pop(); this.out("End"); this.cons.pop(); this.out("End");
      } else {
        this.out(`${t} = 0`); const a = this.cond(e.a); this.out(`If ${a}`); this.cons.push({ tag: "if" }); this.out(`${t} = 1`); this.out("Else");
        const b = this.cond(e.b); this.out(`If ${b}`); this.out(`${t} = 1`); this.out("End"); this.cons.pop(); this.out("End");
      }
      const m = this.sym(); this.out(`${m} = CmpEq ${t} 1`); return m;
    }
    const v = this.ev(e);
    if (v.m) return v.s;
    const z = this.sym(); const m = this.sym();
    this.out(`${z} = CmpEq ${v.s} 0`); this.out(`${m} = MaskNot ${z}`); return m;
  }
  load(r: Region, idx: string): string {
    if (r.elem === "i64") {
      const v = this.sym();
      this.out(`${v} = RegionLoad i64x1 ${r.slot} ${idx}`);
      return v;
    }
    const b = this.sym(); const v = this.sym();
    this.out(`${b} = RegionLoad u8x1 ${r.slot} ${idx}`); this.out(`${v} = Cast ${b}`); return v;
  }
  ev(e: E): V {
    switch (e.k) {
      case "num": return { m: false, s: fmt(e.v), imm: e.v };
      case "id": {
        const l = this.lookup(e.n); if (l) return { m: false, s: l };
        const c = this.P.consts.get(e.n); if (c !== undefined) return { m: false, s: fmt(c), imm: c };
        const dn = e.n.replace(/\.(off|len)$/, ""); if (/\.(off|len)$/.test(e.n) && this.dataNames.has(dn)) return { m: false, s: e.n };
        this.err(e.line, `unknown identifier ${e.n}`);
      }
      case "tern": { const t = this.temp(); const m = this.cond(e.c); this.out(`If ${m}`); this.cons.push({ tag: "if" }); const a = this.val(e.a); this.out(`${t} = ${a}`); this.out("Else"); const b = this.val(e.b); this.out(`${t} = ${b}`); this.cons.pop(); this.out("End"); return { m: false, s: t }; }
      case "un": {
        if (e.op === "!") { const m = this.cond(e.a); const t = this.sym(); this.out(`${t} = MaskNot ${m}`); return { m: true, s: t }; }
        const a = this.val(e.a); const t = this.sym();
        if (e.op === "-") this.out(`${t} = Sub 0 ${a}`); else this.out(`${t} = BitXor ${a} -1`);
        return { m: false, s: t };
      }
      case "idx": {
        if (e.r === "cd") { const i = this.val(e.i); const b = this.sym(), v = this.sym(); this.out(`${b} = ConstDataLoad u8x1 0 ${i}`); this.out(`${v} = Cast ${b}`); return { m: false, s: v }; }
        const r = this.regs.get(e.r); if (!r) this.err(e.line, `unknown region ${e.r}`);
        const i = this.val(e.i); return { m: false, s: this.load(r, i) };
      }
      case "bin": {
        if (e.op === "&&" || e.op === "||") return { m: true, s: this.cond(e) };
        const cmp = ["==", "!=", "<", ">", "<=", ">="];
        if (cmp.includes(e.op)) {
          const a = this.val(e.a), b = this.val(e.b); const t = this.sym();
          if (e.op === "==") this.out(`${t} = CmpEq ${a} ${b}`);
          else if (e.op === "<") this.out(`${t} = CmpLt ${a} ${b}`);
          else if (e.op === ">") this.out(`${t} = CmpGt ${a} ${b}`);
          else { const inner = this.sym(); const base = e.op === "!=" ? "CmpEq" : e.op === "<=" ? "CmpGt" : "CmpLt"; this.out(`${inner} = ${base} ${a} ${b}`); this.out(`${t} = MaskNot ${inner}`); }
          return { m: true, s: t };
        }
        const av = this.ev(e.a), bv = this.ev(e.b);
        if (!av.m && !bv.m && av.imm !== undefined && bv.imm !== undefined) { const f = foldBin(e.op, av.imm, bv.imm); return { m: false, s: fmt(f), imm: f }; }
        const a = this.toVal(av), b = this.toVal(bv); const t = this.sym();
        if (!ARITH[e.op]) this.err(e.line, `bad operator ${e.op}`);
        this.out(`${t} = ${ARITH[e.op]} ${a} ${b}`); return { m: false, s: t };
      }
      case "call": return { m: false, s: this.call(e, false) };
      case "buf": case "null": this.err((e as any).line ?? 0, "buffer expression only valid as FFI argument");
    }
  }
  mat(op: string): string {
    if (op.startsWith("$")) return op;
    const t = this.sym();
    if (/^-?\d+$/.test(op)) this.out(`${t} = ConstI64 i64x1 const_i64=${op}`); else this.out(`${t} = Add ${op} 0`);
    return t;
  }
  call(e: Extract<E, { k: "call" }>, stmt: boolean): string {
    const n = e.n;
    const bi = this.builtin(e, stmt); if (bi !== null) return bi;
    const ff = this.ffiByName.get(n);
    if (ff) return this.ffiCall(e, ff);
    const f = this.fnByName.get(n); if (!f) this.err(e.line, `unknown function ${n}`);
    if (e.args.length !== f.arity) this.err(e.line, `${n}: expected ${f.arity} args, got ${e.args.length}`);
    const args = e.args.map((a) => this.val(a));
    const t = this.sym();
    this.out(`${t} = Call ${f.id}(${args.join(", ")})`);
    return t;
  }
  region(a: E, line: number): Region { if (a.k !== "id") this.err(line, "region name expected"); const r = this.regs.get(a.n); if (!r) this.err(line, `unknown region ${a.n}`); return r; }
  builtin(e: Extract<E, { k: "call" }>, _stmt: boolean): string | null {
    const n = e.n, a = e.args, line = e.line;
    const t = () => this.sym();
    switch (n) {
      case "ltu": { const x = this.val(a[0]), y = this.val(a[1]); const m = t(); this.out(`${m} = CmpLtU ${x} ${y}`); return this.toVal({ m: true, s: m }); }
      case "sar": { const x = this.val(a[0]), y = this.val(a[1]); const r = t(); this.out(`${r} = ShrS ${x} ${y}`); return r; }
      case "region_len": { const r = this.region(a[0], line); const v = t(); this.out(`${v} = RegionLen ${r.slot}`); return v; }
      case "region_grow": { const r = this.region(a[0], line); const d = this.val(a[1]); const v = t(); this.out(`${v} = RegionGrow ${r.slot} ${d}`); return v; }
      case "region_new": { const r = this.region(a[0], line); const d = this.val(a[1]); this.out(`_ = RegionNew ${r.elem}x1 ${r.slot} ${d}`); return "0"; }
      case "sys_exit": { const c = this.val(a[0]); this.out(`SysExit ${c}`); return "0"; }
      case "sys_argc": { const v = t(); this.out(`${v} = SysArgc`); return v; }
      case "sys_argv": { const i = this.val(a[0]); const r = this.region(a[1], line); const o = this.val(a[2]); const m = this.val(a[3]); const v = t(); this.out(`${v} = SysArgv ${i} ${r.slot} ${o} ${m}`); return v; }
      case "sys_read": { const fd = this.val(a[0]); const r = this.region(a[1], line); const o = this.val(a[2]); const l = this.val(a[3]); const v = t(); this.out(`${v} = SysRead ${fd} ${r.slot} ${o} ${l}`); return v; }
      case "sys_write": { const fd = this.val(a[0]); const r = this.region(a[1], line); const o = this.val(a[2]); const l = this.val(a[3]); const v = t(); this.out(`${v} = SysWrite ${fd} ${r.slot} ${o} ${l}`); return v; }
      case "sys_clock": { const cid = this.val(a[0]); const v = t(); this.out(`${v} = SysClockGettime ${cid}`); return v; }
    }
    return null;
  }
  ffiCall(e: Extract<E, { k: "call" }>, ff: Ffi): string {
    if (e.args.length !== ff.kinds.length) this.err(e.line, `${ff.name}: expected ${ff.kinds.length} args`);
    type A = { op?: string; buf?: { r: Region; off: string; len: string } | "null"; kind: string };
    const args: A[] = e.args.map((a, i) => {
      const kind = ff.kinds[i];
      if (kind === "i") return { op: this.mat(this.val(a)), kind };
      if (a.k === "null") return { buf: "null" as const, kind };
      if (a.k !== "buf") this.err(e.line, `${ff.name}: arg ${i} must be @region(off,len) or @null`);
      const r = this.regs.get(a.r); if (!r) this.err(e.line, `unknown region ${a.r}`);
      return { buf: { r, off: this.mat(this.val(a.off)), len: this.mat(this.val(a.len)) }, kind };
    });
    const leased = new Set<Region>();
    for (const a of args) if (a.buf && a.buf !== "null" && a.kind !== "mut") leased.add(a.buf.r);
    for (const r of leased) this.out(`RegionLease ${r.elem}x1 ${r.slot}`);
    const refs: string[] = [];
    let nullc: string | null = null;
    for (const a of args) {
      if (a.op) { refs.push(a.op); continue; }
      const b = this.sym();
      if (a.buf === "null") {
        if (!nullc) { nullc = this.sym(); this.out(`${nullc} = ConstI64 i64x1 const_i64=-1`); }
        const z = this.sym(); this.out(`${z} = ConstI64 i64x1 const_i64=0`);
        const kind = a.kind === "mut" ? "ptr_mut" : a.kind === "nul" ? "ptr_nul" : "ptr_ro";
        this.out(`${b} = FfiBuf i64x1 a=${this.nullSlot()} b=${kind} c=${nullc} d=${z}`);
      } else {
        const kind = a.kind === "mut" ? "ptr_mut" : a.kind === "nul" ? "ptr_nul" : "ptr_ro";
        this.out(`${b} = FfiBuf i64x1 a=${a.buf!.r.slot} b=${kind} c=${a.buf!.off} d=${a.buf!.len}`);
      }
      refs.push(b);
    }
    if (refs.length > 3) { const x = refs.slice(3); while (x.length < 3) x.push("none"); this.out(`_ = CallArg i64x1 proof=1 a=${x[0]} b=${x[1]} c=${x[2]}`); }
    const f3 = [0, 1, 2].map((i) => refs[i] ?? "none");
    const r = this.sym();
    this.out(`${r} = FfiCall i64x1 a=${ff.id} b=${f3[0]} c=${f3[1]} d=${f3[2]}`);
    for (const reg of leased) this.out(`RegionEndLease ${reg.elem}x1 ${reg.slot}`);
    if (ff.ret === "i32") { const a = this.sym(), b = this.sym(); this.out(`${a} = Shl ${r} 32`); this.out(`${b} = ShrS ${a} 32`); return b; }
    return r;
  }
  nullSlot(): number { const r = this.regs.get("io"); return r ? r.slot : this.firstSlot(); }
  firstSlot(): number { return [...this.regs.values()][0].slot; }
}

function fmt(v: bigint): string { return v.toString(); }

function preprocess(srcPath: string, seen: string[] = []): string {
  const real = path.resolve(srcPath);
  if (seen.includes(real)) throw new Error(`include cycle: ${real}`);
  const dir = path.dirname(real);
  return fs.readFileSync(real, "utf8").split("\n").map((ln) => {
    const m = /^\s*include\s+"([^"]+)"\s*;\s*$/.exec(ln);
    return m ? preprocess(path.resolve(dir, m[1]), [...seen, real]) : ln;
  }).join("\n");
}

function defaultImportRegions(imp: Imp, regions: Region[]): Region[] {
  if (imp.effRegions !== null) {
    return imp.effRegions.map((al) => {
      const r = regions.find((x) => x.alias === al);
      if (!r) throw new Error(`import ${imp.name}: unknown region alias ${al}`);
      return r;
    });
  }
  const mod = imp.name.split("::")[0];
  if (mod === "base64") return regions.filter((r) => r.name.startsWith("base64."));
  if (mod === "tls") return regions.filter((r) => r.name.startsWith("tls."));
  if (mod === "ws") return regions.filter((r) => r.name.startsWith("ws."));
  if (mod === "wa_crypto" || mod === "wa_proto" || mod === "wa_noise" || mod === "wa_binary") {
    return regions.filter((r) => r.name.startsWith("wam."));
  }
  if (mod.startsWith("tg_")) return regions.filter((r) => r.name.startsWith("tgm."));
  return regions;
}

export function compile(srcPath: string): string {
  const src = preprocess(srcPath);
  const P = new Parser(lex(src, path.basename(srcPath)), path.basename(srcPath)).parse();
  if (!P.mod) throw new Error(`${srcPath}: missing module`);
  P.imports.forEach((im, i) => (im.id = i));
  P.fns.forEach((f, i) => (f.id = P.imports.length + i));
  const fnByName = new Map<string, { id: number; arity: number }>();
  for (const im of P.imports) {
    fnByName.set(im.name, { id: im.id, arity: im.arity });
    const sh = im.name.split("::").pop()!;
    if (!fnByName.has(sh)) fnByName.set(sh, { id: im.id, arity: im.arity });
  }
  for (const f of P.fns) {
    if (fnByName.has(f.name) && !P.imports.some((im) => im.name.endsWith("::" + f.name))) throw new Error(`duplicate func ${f.name}`);
    fnByName.set(f.name, { id: f.id, arity: f.params.length });
  }
  const ffiByName = new Map(P.ffis.map((f) => [f.name, f]));
  const regs = new Map(P.regions.map((r) => [r.alias, r]));
  const dataNames = new Set(P.datas.map((d) => d.name));
  const L: string[] = [];
  L.push(`# Generated by wlc (tg-rl-gen) -- plain Compact .rul, no .rls. Module ${P.mod}.`);
  L.push(`cap ${P.cap}`);
  L.push("default fg=1 pol=simd", "");
  for (const r of P.regions) L.push(`${r.exp ? "export" : "import"} region ${r.name} ${r.slot}`);
  for (const im of P.imports) L.push(`import func ${im.name} ${im.id}`);
  for (const f of P.fns) if (f.exported) L.push(`export func ${P.mod}::${f.name} ${f.id}`);
  L.push("");
  for (const f of P.ffis) L.push(`ffi ${f.id} lib="${f.lib}" sym="${f.sym}" params=${f.kinds.length ? f.kinds.map((k) => (k === "i" ? "i64" : k === "ro" ? "ptr_ro" : k === "mut" ? "ptr_mut" : "ptr_nul")).join(",") : "none"} ret=${f.ret === "void" ? "void" : "i64"} worker_safe=true`);
  L.push("");
  if (P.datas.length) {
    L.push("data seg 0 {"); for (const d of P.datas) L.push(`  ${d.name} = hex "${d.hex}"`); L.push("}"); L.push("");
  }
  let pn = P.datas.length ? 2 : 1;
  const proofs: string[] = [];
  for (const r of P.regions) proofs.push(`proof ${pn++} rule=region_decl target=${r.slot} lo=0 hi=${r.hi} witness=${r.elem}:plain`);
  for (const im of P.imports) proofs.push(`proof ${pn++} rule=func_sig target=${im.id} lo=${im.arity} hi=${im.arity ? Array(im.arity).fill("i64").join(",") : "0"} witness=i64`);
  for (const f of P.fns) proofs.push(`proof ${pn++} rule=func_sig target=${f.id} lo=${f.params.length} hi=${f.params.length ? Array(f.params.length).fill("i64").join(",") : "0"} witness=i64`);
  for (const im of P.imports) {
    const effs = defaultImportRegions(im, P.regions);
    if (effs.length === 0) proofs.push(`proof ${pn++} rule=func_region_effect func=${im.id} slot=none pre=owned post=owned`);
    else for (const r of effs) proofs.push(`proof ${pn++} rule=func_region_effect func=${im.id} slot=${r.slot} pre=owned post=owned`);
  }
  for (const f of P.fns) {
    for (const r of P.regions) proofs.push(`proof ${pn++} rule=func_region_effect func=${f.id} slot=${r.slot} pre=owned post=owned`);
  }
  L.push(...proofs, "");
  for (const f of P.fns) {
    const fe = new FnEmit(P, f, regs, fnByName, ffiByName, dataNames);
    L.push(...fe.compile());
  }
  const last = P.fns[P.fns.length - 1];
  L.push(`output $fn_${last.id}`, "");
  return L.join("\n");
}

if (import.meta.main) {
  const [inp, outp] = process.argv.slice(2);
  fs.writeFileSync(outp, compile(inp));
}
