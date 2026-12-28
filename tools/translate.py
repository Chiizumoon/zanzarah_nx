#!/usr/bin/env python3
"""x86 -> C++ translator, v1 (integer subset). Output is derived from the game: never commit it.
Usage: translate.py zanthp.exe build/functions.json generated"""
import sys, json, os, collections, pefile, capstone
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

R32 = ['eax','ecx','edx','ebx','esp','ebp','esi','edi']
SUB = {}
for r in ('eax','ecx','edx','ebx'):
    SUB[r[1]+'x']=(r,0,2); SUB[r[1]+'l']=(r,0,1); SUB[r[1]+'h']=(r,1,1)
for r in ('esp','ebp','esi','edi'): SUB[r[1:]]=(r,0,2)
CC = {'e':'c.zf','z':'c.zf','ne':'!c.zf','nz':'!c.zf','b':'c.cf','ae':'!c.cf','be':'(c.cf||c.zf)',
      'a':'(!c.cf&&!c.zf)','s':'c.sf','ns':'!c.sf','l':'(c.sf!=c.of)','ge':'(c.sf==c.of)',
      'le':'(c.zf||c.sf!=c.of)','g':'(!c.zf&&c.sf==c.of)','o':'c.of','no':'!c.of'}

class Unsupported(Exception): pass

class Tr:
    def __init__(s, ins): s.i = ins
    def reg(s, n): return s.i.reg_name(n)
    def addr(s, o, lea=False):
        m = o.mem
        seg = s.reg(m.segment) if m.segment else None
        if seg == 'gs': raise Unsupported('gs')
        p = [f'0x{m.disp & 0xffffffff:x}u']
        if seg == 'fs' and not lea: p.append('c.fs')   # guest address of the thread block
        if m.base: p.append('c.'+s.reg(m.base))
        if m.index: p.append(f'c.{s.reg(m.index)}*{m.scale}u')
        return '(uint32_t)(' + '+'.join(p) + ')'
    def get(s, o):
        if o.type == X86_OP_IMM: return f'0x{o.imm & ((1<<8*o.size)-1):x}u'
        if o.type == X86_OP_MEM: return f'rd{o.size*8}({s.addr(o)})'
        n = s.reg(o.reg)
        if n in R32: return 'c.'+n
        if n not in SUB: raise Unsupported('register '+n)
        r, byte, size = SUB[n]
        return f'((c.{r}>>{byte*8})&0x{(1<<size*8)-1:x}u)'
    def set(s, o, v):
        if o.type == X86_OP_MEM: return f'wr{o.size*8}({s.addr(o)},{v});'
        n = s.reg(o.reg)
        if n in R32: return f'c.{n}={v};'
        if n not in SUB: raise Unsupported('register '+n)
        r, byte, size = SUB[n]; mask = ((1<<size*8)-1) << byte*8
        return f'c.{r}=(c.{r}&0x{~mask & 0xffffffff:x}u)|((({v})<<{byte*8})&0x{mask:x}u);'

    def string(s):
        i = s.i; op = i.opcode[0]; n = 1 if not op & 1 else (2 if 0x66 in i.prefix else 4)
        rp = i.prefix[0]; b = n*8
        if 0x67 in i.prefix or i.prefix[1] in (0x64,0x65): raise Unsupported('string prefix')
        kind = op & 0xfe
        if kind == 0xa4: body = f'wr{b}(c.edi,rd{b}(c.esi));c.esi+={n}u;c.edi+={n}u;'
        elif kind == 0xaa: body = f'wr{b}(c.edi,c.eax);c.edi+={n}u;'
        elif kind == 0xae: body = f'sub<{b}>(c,c.eax,rd{b}(c.edi));c.edi+={n}u;'
        else: body = f'sub<{b}>(c,rd{b}(c.esi),rd{b}(c.edi));c.esi+={n}u;c.edi+={n}u;'
        if rp not in (0xf2,0xf3): return body
        stop = ''
        if kind in (0xa6,0xae): stop = 'if(c.zf) break;' if rp == 0xf2 else 'if(!c.zf) break;'
        return f'while(c.ecx){{{body}c.ecx--;{stop}}}'

    def emit(s, funcs):
        i = s.i; m = i.mnemonic; o = i.operands
        if m == 'int3': return 'trap(c,0);'
        if m in ('nop','cld','wait'): return ''
        if i.opcode[0] in (0xa4,0xa5,0xa6,0xa7,0xaa,0xab,0xae,0xaf): return s.string()
        if m in ('shl','sal','shr','sar'):
            f = 'shl' if m == 'sal' else m
            n = s.get(o[1]) if len(o) > 1 else '1u'
            return s.set(o[0], f'{f}_<{o[0].size*8}>(c,{s.get(o[0])},{n})')
        if m in ('adc','sbb'): return s.set(o[0], f'{m}_<{o[0].size*8}>(c,{s.get(o[0])},{s.get(o[1])})')
        if m.startswith('set') and m[3:] in CC: return s.set(o[0], f'(({CC[m[3:]]})?1u:0u)')
        if m == 'xchg':
            if any(x.type == X86_OP_MEM for x in o): raise Unsupported('xchg mem')
            return f'{{uint32_t a={s.get(o[0])},b={s.get(o[1])};{s.set(o[0],"b")}{s.set(o[1],"a")}}}'
        if m == 'imul' and len(o) > 1:
            a, b = (o[0], o[1]) if len(o) == 2 else (o[1], o[2])
            return s.set(o[0], f'imul_<{o[0].size*8}>(c,{s.get(a)},{s.get(b)})')
        if m in ('mul','imul','div','idiv'):
            if o[0].size != 4: raise Unsupported(m+' 8/16')
            return f'{m}32(c,{s.get(o[0])});'
        if m == 'mov': return s.set(o[0], s.get(o[1]))
        if m == 'movzx': return s.set(o[0], s.get(o[1]))
        if m == 'movsx': return s.set(o[0], f'(uint32_t)(int32_t)(int{o[1].size*8}_t){s.get(o[1])}')
        if m == 'lea': return s.set(o[0], s.addr(o[1], True))
        if m in ('add','sub','cmp','and','or','xor','test'):
            bits = o[0].size*8
            kind = {'add':'add','sub':'sub','cmp':'sub'}.get(m, 'logic')
            a, b = s.get(o[0]), s.get(o[1])
            if kind == 'logic':
                op = {'and':'&','test':'&','or':'|','xor':'^'}[m]
                e = f'logic<{bits}>(c,{a}{op}{b})'
            else: e = f'{kind}<{bits}>(c,{a},{b})'
            return e+';' if m in ('cmp','test') else s.set(o[0], e)
        if m in ('inc','dec'):
            f = 'add' if m == 'inc' else 'sub'
            return '{bool k=c.cf;' + s.set(o[0], f'{f}<{o[0].size*8}>(c,{s.get(o[0])},1u)') + 'c.cf=k;}'
        if m == 'neg': return s.set(o[0], f'sub<{o[0].size*8}>(c,0u,{s.get(o[0])})')
        if m == 'not': return s.set(o[0], f'~{s.get(o[0])}')
        if m == 'push':
            if o[0].size != 4: raise Unsupported('push16')
            return f'{{uint32_t v={s.get(o[0])};c.esp-=4;wr32(c.esp,v);}}'
        if m == 'pop': return '{uint32_t v=rd32(c.esp);c.esp+=4;' + s.set(o[0],'v') + '}'
        if m == 'leave': return 'c.esp=c.ebp;c.ebp=rd32(c.esp);c.esp+=4;'
        if m == 'cdq': return 'c.edx=(c.eax>>31)?0xffffffffu:0u;'
        if m == 'ret': return f'c.esp+={4 + (o[0].imm if o else 0)};return;'
        if m in ('call','jmp') and o[0].type != X86_OP_IMM:
            t = s.get(o[0])
            if m == 'call':
                return f'{{uint32_t t={t};c.esp-=4;wr32(c.esp,0x{i.address+i.size:x}u);dispatch(c,t);}}'
            table = s.tables.get(i.address)
            cases = ''.join(f'case 0x{x:x}u: goto L_{x:x};' for x in sorted(set(table or [])))
            return f'{{uint32_t t={t};switch(t){{{cases}default: dispatch(c,t);return;}}}}'
        if m[0] == 'j' and o[0].type == X86_OP_IMM:
            t = o[0].imm
            if m == 'jmp': return f'goto L_{t:x};'
            if m[1:] in CC: return f'if({CC[m[1:]]}) goto L_{t:x};'
        if m == 'call' and o[0].type == X86_OP_IMM:
            return f'c.esp-=4;wr32(c.esp,0x{i.address+i.size:x}u);f_{o[0].imm:x}(c);'
        raise Unsupported(m)

def function(md, code, lo, start, funcs):
    todo, ins, tables = [start], {}, {}
    while todo:
        a = todo.pop()
        while a not in ins:
            if not lo <= a < lo+len(code): raise Unsupported('leaves .text')
            i = next(md.disasm(code[a-lo:a-lo+16], a, 1), None)
            if not i: raise Unsupported('decode')
            ins[a] = i
            if i.mnemonic[0] == 'j':
                op = i.operands[0]
                if op.type == X86_OP_IMM: todo.append(op.imm)
                elif op.type == X86_OP_MEM and op.mem.scale == 4 and not op.mem.base and lo <= op.mem.disp < lo+len(code):
                    t = op.mem.disp; tables[a] = []
                    while t+4 <= lo+len(code):
                        v = int.from_bytes(code[t-lo:t-lo+4],'little')
                        if not lo <= v < lo+len(code): break
                        tables[a].append(v); todo.append(v); t += 4
                if i.mnemonic == 'jmp': break
            if i.mnemonic in ('ret','int3'): break
            a += i.size
    out = [f'void f_{start:x}(Cpu& c){{', f'  goto L_{start:x};']
    calls = set()
    for a in sorted(ins):
        i = ins[a]
        tr = Tr(i); tr.tables = tables
        out.append(f'L_{a:x}: {tr.emit(funcs)}')
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM: calls.add(i.operands[0].imm)
    out.append('}')
    return '\n'.join(out), calls

def program(done, include):
    """Full C++ source: translated functions, trapping stubs, address dispatcher."""
    missing = sorted(set().union(*(c for _, c in done.values())) - done.keys())
    out = [f'#include "{include}"'] + [f'void f_{f:x}(Cpu&);' for f in sorted(done.keys()|set(missing))]
    out += [f'void f_{f:x}(Cpu& c){{trap(c,0x{f:x}u);}}' for f in missing]
    out += [src for src, _ in done.values()]
    out.append('void dispatch(Cpu& c,uint32_t t){switch(t){')
    out += [f'case 0x{f:x}u: f_{f:x}(c);return;' for f in done]
    out.append('default: trap(c,t);}}')
    return '\n'.join(out) + '\n'

def translate(exe, funcs):
    pe = pefile.PE(exe); t = pe.sections[0]
    lo = pe.OPTIONAL_HEADER.ImageBase + t.VirtualAddress
    code = t.get_data()[:t.Misc_VirtualSize]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    done, why = {}, collections.Counter()
    for f in sorted(funcs):
        try: done[f] = function(md, code, lo, f, funcs)
        except Unsupported as e: why[str(e)] += 1
    return done, why, lo, code

if __name__ == '__main__':
    funcs = {int(x, 16) for x in json.load(open(sys.argv[2]))}
    done, why, _, _ = translate(sys.argv[1], funcs)
    os.makedirs(sys.argv[3], exist_ok=True)
    rt = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'runtime', 'cpu.h')
    with open(f'{sys.argv[3]}/funcs.cpp', 'w') as fh: fh.write(program(done, rt))
    closed = set(done)
    while True:
        bad = {f for f in closed if not done[f][1] <= closed}
        if not bad: break
        closed -= bad
    print(f'all direct callees translated: {len(closed)}')
    print(f'translated {len(done)} of {len(funcs)}')
    print(why.most_common(20))
