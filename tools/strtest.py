#!/usr/bin/env python3
"""String instructions and fs: against Unicorn (DF=0). No game files needed."""
import os, sys, random, subprocess, ctypes, capstone
from unicorn import *
from unicorn.x86_const import *
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import translate as T
CASES = ['a4','a5','66a5','f3a4','f3a5','aa','ab','66ab','f3aa','f3ab','ae','f2ae','f3ae','f2af','a6','f3a6','f3a7','f2a6']
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
src = ['#include "%s/runtime/cpu.h"' % os.path.abspath('.'), 'uint8_t* g_mem; void dispatch(Cpu&,uint32_t){}']
for h in CASES:
    i = next(md.disasm(bytes.fromhex(h), 0x1000))
    src.append(f'extern "C" void t_{h}(uint32_t* r,uint8_t* mem){{g_mem=mem;Cpu c={{r[0],r[1],0,0,0,0,r[2],r[3]}};c.zf=r[4]&1;c.df=(r[4]>>1)&1;'
               f'{T.Tr(i).emit(set())}r[0]=c.eax;r[1]=c.ecx;r[2]=c.esi;r[3]=c.edi;r[4]=c.zf;}}')
os.makedirs('build', exist_ok=True); open('build/str.cpp','w').write('\n'.join(src))
subprocess.run(['g++','-O1','-shared','-fPIC','build/str.cpp','-o','build/str.so'], check=True)
lib = ctypes.CDLL('build/str.so'); random.seed(3)
regs = [UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_ESI,UC_X86_REG_EDI]
failed = []
for h in CASES:
    code = bytes.fromhex(h)
    for k in range(600):
        data = bytes(random.choice((0,1)) for _ in range(0x1000))
        v = [random.choice((0,1,0x01010101)), random.randrange(0,20), 0x2000+random.randrange(0x100), 0x2000+random.randrange(0x200)]
        zf = random.getrandbits(1); df = random.getrandbits(1)
        v[2] += 0x80; v[3] += 0x80
        uc = Uc(UC_ARCH_X86, UC_MODE_32); uc.mem_map(0,0x4000); uc.mem_write(0x1000,code); uc.mem_write(0x2000,data)
        for r,x in zip(regs,v): uc.reg_write(r,x)
        uc.reg_write(UC_X86_REG_EFLAGS, 2|(zf<<6)|(df<<10))
        uc.emu_start(0x1000, 0x1000+len(code))
        mem = (ctypes.c_uint8*0x4000).from_buffer_copy(bytes(uc.mem_read(0,0x2000))+data+bytes(0x1000))
        mem[0x2000:0x3000] = data
        r = (ctypes.c_uint32*5)(*v, zf|(df<<1)); getattr(lib,'t_'+h)(r, mem)
        exp = [uc.reg_read(x) for x in regs] + [(uc.reg_read(UC_X86_REG_EFLAGS)>>6)&1]
        if list(r) != exp or bytes(mem[0x2000:0x3000]) != bytes(uc.mem_read(0x2000,0x1000)):
            failed.append((h,v,list(r),exp)); break
# fs: must be relative to the thread block, lea must not be
def emit(h): return T.Tr(next(md.disasm(bytes.fromhex(h), 0))).emit(set())
assert 'c.fs' in emit('64a100000000') and 'c.fs' not in emit('648d00')
print(f'string forms: {len(CASES)}, failed: {len(failed)}'); print(failed[:5])
