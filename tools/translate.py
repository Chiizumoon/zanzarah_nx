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
      'le':'(c.zf||c.sf!=c.of)','g':'(!c.zf&&c.sf==c.of)','o':'c.of','no':'!c.of','p':'c.pf','np':'!c.pf'}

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
        if kind == 0xa4: body = f'wr{b}(c.edi,rd{b}(c.esi));c.esi+=(c.df?-{n}u:{n}u);c.edi+=(c.df?-{n}u:{n}u);'
        elif kind == 0xaa: body = f'wr{b}(c.edi,c.eax);c.edi+=(c.df?-{n}u:{n}u);'
        elif kind == 0xae: body = f'sub<{b}>(c,c.eax,rd{b}(c.edi));c.edi+=(c.df?-{n}u:{n}u);'
        else: body = f'sub<{b}>(c,rd{b}(c.esi),rd{b}(c.edi));c.esi+=(c.df?-{n}u:{n}u);c.edi+=(c.df?-{n}u:{n}u);'
        if rp not in (0xf2,0xf3): return body
        stop = ''
        if kind in (0xa6,0xae): stop = 'if(c.zf) break;' if rp == 0xf2 else 'if(!c.zf) break;'
        return f'while(c.ecx){{{body}c.ecx--;{stop}}}'

    def fpu(s):
        i = s.i; op = i.opcode[0]; mr = i.modrm; g = (mr >> 3) & 7; n = mr & 7
        AR = {0:'{a}+{b}',1:'{a}*{b}',4:'{a}-{b}',5:'{b}-{a}',6:'{a}/{b}',7:'{b}/{a}'}
        bad = Unsupported('x87 '+i.mnemonic)
        if mr < 0xc0:
            a = s.addr(i.operands[0])
            if op in (0xd8,0xdc,0xda,0xde):
                src = {0xd8:f'ldf32({a})',0xdc:f'ldf64({a})',0xda:f'(double)(int32_t)rd32({a})',0xde:f'(double)(int16_t)rd16({a})'}[op]
                if g in (2,3): return f'fcom_(c,ST(c,0),{src});' + ('fpop(c);' if g == 3 else '')
                return f'ST(c,0)=pc(c,{AR[g].format(a="ST(c,0)",b=src)});'
            T = {(0xd9,0):f'fpush(c,ldf32({a}));', (0xd9,2):f'stf32({a},ST(c,0));', (0xd9,3):f'stf32({a},ST(c,0));fpop(c);',
                 (0xd9,5):f'c.cw=rd16({a});', (0xd9,7):f'wr16({a},c.cw);',
                 (0xdd,0):f'fpush(c,ldf64({a}));', (0xdd,2):f'stf64({a},ST(c,0));', (0xdd,3):f'stf64({a},ST(c,0));fpop(c);',
                 (0xdd,7):f'wr16({a},fsw(c));', (0xdd,6):f'fsave_(c,{a});', (0xdb,5):f'fpush(c,ld80({a}));', (0xdb,7):f'st80({a},ST(c,0));fpop(c);', (0xdd,4):f'frstor_(c,{a});',
                 (0xdb,0):f'fpush(c,(double)(int32_t)rd32({a}));', (0xdb,2):f'wr32({a},(uint32_t)fist(c,32));',
                 (0xdb,3):f'wr32({a},(uint32_t)fist(c,32));fpop(c);',
                 (0xdf,0):f'fpush(c,(double)(int16_t)rd16({a}));', (0xdf,2):f'wr16({a},(uint32_t)fist(c,16));',
                 (0xdf,3):f'wr16({a},(uint32_t)fist(c,16));fpop(c);',
                 (0xdf,5):f'fpush(c,(double)rd<int64_t>({a}));', (0xdf,7):f'wr<int64_t>({a},fist(c,64));fpop(c);'}
            if (op,g) in T: return T[(op,g)]
            raise bad
        if op == 0xd8:
            if g in (2,3): return f'fcom_(c,ST(c,0),ST(c,{n}));' + ('fpop(c);' if g == 3 else '')
            return f'ST(c,0)=pc(c,{AR[g].format(a="ST(c,0)",b=f"ST(c,{n})")});'
        if op in (0xdc,0xde):
            if op == 0xde and mr == 0xd9: return 'fcom_(c,ST(c,0),ST(c,1));fpop(c);fpop(c);'
            if g in (2,3): raise bad
            # reversed register forms: /4 is fsubr, /5 is fsub
            e = {0:'{d}+{s}',1:'{d}*{s}',4:'{s}-{d}',5:'{d}-{s}',6:'{s}/{d}',7:'{d}/{s}'}[g].format(d=f'ST(c,{n})',s='ST(c,0)')
            return f'ST(c,{n})=pc(c,{e});' + ('fpop(c);' if op == 0xde else '')
        if op == 0xd9:
            if g == 0: return f'{{double v=ST(c,{n});fpush(c,v);}}'
            if g == 1: return f'std::swap(ST(c,0),ST(c,{n}));'
            one = {0xd0:'', 0xe0:'ST(c,0)=-ST(c,0);', 0xe1:'ST(c,0)=std::fabs(ST(c,0));', 0xe4:'fcom_(c,ST(c,0),0.0);',
              0xe8:'fpush(c,1.0);', 0xe9:'fpush(c,3.3219280948873622);', 0xea:'fpush(c,1.4426950408889634);',
              0xeb:'fpush(c,3.141592653589793);', 0xec:'fpush(c,0.30102999566398120);', 0xed:'fpush(c,0.69314718055994531);',
              0xee:'fpush(c,0.0);', 0xf0:'ST(c,0)=std::expm1(ST(c,0)*0.69314718055994531);',
              0xf1:'ST(c,1)=ST(c,1)*std::log2(ST(c,0));fpop(c);', 0xf2:'ST(c,0)=std::tan(ST(c,0));fpush(c,1.0);c.sw&=~0x400;',
              0xf3:'ST(c,1)=std::atan2(ST(c,1),ST(c,0));fpop(c);', 0xf8:'ST(c,0)=std::fmod(ST(c,0),ST(c,1));c.sw&=~0x400;', 0xf5:'ST(c,0)=std::remainder(ST(c,0),ST(c,1));c.sw&=~0x400;',
              0xfa:'ST(c,0)=pc(c,std::sqrt(ST(c,0)));', 0xfb:'{double v=ST(c,0);ST(c,0)=std::sin(v);fpush(c,std::cos(v));}c.sw&=~0x400;',
              0xfc:'ST(c,0)=fround(c,ST(c,0));', 0xfd:'ST(c,0)=std::ldexp(ST(c,0),(int)std::trunc(ST(c,1)));',
              0xfe:'ST(c,0)=std::sin(ST(c,0));c.sw&=~0x400;', 0xff:'ST(c,0)=std::cos(ST(c,0));c.sw&=~0x400;'}
            if mr in one: return one[mr]
            raise bad
        if op == 0xdd:
            if g == 0: return ''
            if g in (2,3): return f'ST(c,{n})=ST(c,0);' + ('fpop(c);' if g == 3 else '')
            if g in (4,5): return f'fcom_(c,ST(c,0),ST(c,{n}));' + ('fpop(c);' if g == 5 else '')
        if op == 0xda and mr == 0xe9: return 'fcom_(c,ST(c,0),ST(c,1));fpop(c);fpop(c);'
        if op == 0xdb and mr == 0xe2: return 'c.sw&=0x7f00;'
        if op == 0xdb and mr == 0xe3: return 'c.sw=0;c.cw=0x37f;c.top=0;'
        if op == 0xdf and mr == 0xe0: return 'c.eax=(c.eax&0xffff0000u)|fsw(c);'
        raise bad

    def emit(s, funcs):
        i = s.i; m = i.mnemonic; o = i.operands
        if 0xd8 <= i.opcode[0] <= 0xdf: return s.fpu()
        if m == 'sahf': return '{uint32_t h=c.eax>>8;c.sf=h&0x80;c.zf=h&0x40;c.pf=h&4;c.cf=h&1;}'
        if m == 'int3': return 'trap(c,0);'
        if m in ('nop','wait'): return ''
        if m in ('cld','std'): return f'c.df={int(m=="std")};'
        if i.opcode[0] in (0xa4,0xa5,0xa6,0xa7,0xaa,0xab,0xae,0xaf): return s.string()
        if m in ('shl','sal','shr','sar'):
            f = 'shl' if m == 'sal' else m
            n = s.get(o[1]) if len(o) > 1 else '1u'
            return s.set(o[0], f'{f}_<{o[0].size*8}>(c,{s.get(o[0])},{n})')
        if m in ('shld','shrd'):
            if o[0].size != 4: raise Unsupported(m+' 16')
            return s.set(o[0], f'{m}32(c,{s.get(o[0])},{s.get(o[1])},{s.get(o[2])})')
        if m in ('rcl','rcr'):
            n = s.get(o[1]) if len(o) > 1 else '1u'
            return s.set(o[0], f'{m}_<{o[0].size*8}>(c,{s.get(o[0])},{n})')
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

def program(done, include, external='trap(c,t)'):
    """Full C++ source: translated functions, trapping stubs, address dispatcher."""
    missing = sorted(set().union(*(c for _, c in done.values())) - done.keys())
    out = [f'#include "{include}"'] + [f'void f_{f:x}(Cpu&);' for f in sorted(done.keys()|set(missing))]
    out += [f'void f_{f:x}(Cpu& c){{trap(c,0x{f:x}u);}}' for f in missing]
    out += [src for src, _ in done.values()]
    out.append('void dispatch(Cpu& c,uint32_t t){switch(t){')
    out += [f'case 0x{f:x}u: f_{f:x}(c);return;' for f in done]
    out.append('default: ' + external + ';}}')
    return '\n'.join(out) + '\n'

def write_shards(done, include, out, external, per=700):
    """Split the program into several files so that the compiler does not run out of memory."""
    missing = sorted(set().union(*(c for _, c in done.values())) - done.keys())
    with open(f'{out}/funcs.h', 'w') as fh:
        fh.write(f'#pragma once\n#include "{include}"\n')
        fh.writelines(f'void f_{f:x}(Cpu&);\n' for f in sorted(done.keys() | set(missing)))
    for old in os.listdir(out):
        if old.endswith('.cpp'): os.remove(os.path.join(out, old))
    bodies = [src for src, _ in done.values()]
    for k in range(0, len(bodies), per):
        with open(f'{out}/funcs_{k//per:02}.cpp', 'w') as fh:
            fh.write('#include "funcs.h"\n' + '\n'.join(bodies[k:k+per]) + '\n')
    with open(f'{out}/dispatch.cpp', 'w') as fh:
        fh.write('#include "funcs.h"\n')
        fh.writelines(f'void f_{f:x}(Cpu& c){{trap(c,0x{f:x}u);}}\n' for f in missing)
        fh.write('void dispatch(Cpu& c,uint32_t t){switch(t){\n')
        fh.writelines(f'case 0x{f:x}u: f_{f:x}(c);return;\n' for f in done)
        fh.write('default: ' + external + ';}}\n')

def translate(exe, funcs):
    pe = pefile.PE(exe); t = pe.sections[0]
    lo = pe.OPTIONAL_HEADER.ImageBase + t.VirtualAddress
    last = max((x for x in pe.sections if x.Characteristics & 0x20000000), key=lambda x: x.VirtualAddress)
    code = pe.get_memory_mapped_image()[t.VirtualAddress:last.VirtualAddress + last.Misc_VirtualSize]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    done, why = {}, collections.Counter()
    for f in sorted(funcs):
        try: done[f] = function(md, code, lo, f, funcs)
        except Unsupported as e: why[str(e)] += 1
    return done, why, lo, code

if __name__ == '__main__':
    funcs = {int(x, 16) for x in json.load(open(sys.argv[2]))}
    extra = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'host', 'entries.txt')
    if os.path.exists(extra):   # entry points discovered while running
        funcs |= {int(x, 16) for x in open(extra).read().split()}
    done, why, _, _ = translate(sys.argv[1], funcs)
    os.makedirs(sys.argv[3], exist_ok=True)
    rt = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'runtime', 'cpu.h')
    write_shards(done, rt, sys.argv[3], 'external(c,t)')
    closed = set(done)
    while True:
        bad = {f for f in closed if not done[f][1] <= closed}
        if not bad: break
        closed -= bad
    print(f'all direct callees translated: {len(closed)}')
    print(f'translated {len(done)} of {len(funcs)}')
    print(why.most_common(20))
