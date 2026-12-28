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
    def addr(s, o):
        m = o.mem
        if m.segment and s.reg(m.segment) in ('fs','gs'): raise Unsupported('fs/gs')
        p = [f'0x{m.disp & 0xffffffff:x}u']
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

    def emit(s, funcs):
        i = s.i; m = i.mnemonic; o = i.operands
        if m in ('nop','int3'): return ''
        if m == 'mov': return s.set(o[0], s.get(o[1]))
        if m == 'movzx': return s.set(o[0], s.get(o[1]))
        if m == 'movsx': return s.set(o[0], f'(uint32_t)(int32_t)(int{o[1].size*8}_t){s.get(o[1])}')
        if m == 'lea': return s.set(o[0], s.addr(o[1]))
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
        if m[0] == 'j' and o[0].type == X86_OP_IMM:
            t = o[0].imm
            if m == 'jmp': return f'goto L_{t:x};'
            if m[1:] in CC: return f'if({CC[m[1:]]}) goto L_{t:x};'
        if m == 'call' and o[0].type == X86_OP_IMM and o[0].imm in funcs:
            return f'c.esp-=4;wr32(c.esp,0x{i.address+i.size:x}u);f_{o[0].imm:x}(c);'
        raise Unsupported(m)

def function(md, code, lo, start, funcs):
    todo, ins = [start], {}
    while todo:
        a = todo.pop()
        while a not in ins:
            if not lo <= a < lo+len(code): raise Unsupported('leaves .text')
            i = next(md.disasm(code[a-lo:a-lo+16], a, 1), None)
            if not i: raise Unsupported('decode')
            ins[a] = i
            if i.mnemonic[0] == 'j':
                if i.operands[0].type != X86_OP_IMM: raise Unsupported('indirect jump')
                todo.append(i.operands[0].imm)
                if i.mnemonic == 'jmp': break
            if i.mnemonic in ('ret','int3'): break
            a += i.size
    out = [f'void f_{start:x}(Cpu& c){{', f'  goto L_{start:x};']
    calls = set()
    for a in sorted(ins):
        i = ins[a]
        out.append(f'L_{a:x}: {Tr(i).emit(funcs)}')
        if i.mnemonic == 'call': calls.add(i.operands[0].imm)
    out.append('}')
    return '\n'.join(out), calls

def translate(exe, funcs):
    pe = pefile.PE(exe); t = pe.sections[0]
    lo = pe.OPTIONAL_HEADER.ImageBase + t.VirtualAddress
    code = t.get_data()[:t.Misc_VirtualSize]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    done, why = {}, collections.Counter()
    for f in sorted(funcs):
        try: done[f] = function(md, code, lo, f, funcs)
        except Unsupported as e: why[str(e)] += 1
    # a function is only usable if everything it calls is also translated
    while True:
        bad = [f for f, (_, c) in done.items() if not c <= done.keys()]
        if not bad: break
        for f in bad: del done[f]; why['calls untranslated function'] += 1
    return done, why, lo, code

if __name__ == '__main__':
    funcs = {int(x, 16) for x in json.load(open(sys.argv[2]))}
    done, why, _, _ = translate(sys.argv[1], funcs)
    os.makedirs(sys.argv[3], exist_ok=True)
    rt = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'runtime', 'cpu.h')
    with open(f'{sys.argv[3]}/funcs.cpp', 'w') as fh:
        fh.write(f'#include "{rt}"\n' + ''.join(f'void f_{f:x}(Cpu&);\n' for f in done))
        fh.write('\n'.join(src for src, _ in done.values()) + '\n')
    print(f'translated {len(done)} of {len(funcs)}')
    print(why.most_common(20))
