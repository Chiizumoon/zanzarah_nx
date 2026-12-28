#!/usr/bin/env python3
"""Per-instruction test (registers and defined flags) against Unicorn. No game files needed."""
import os, sys, random, subprocess, ctypes, capstone
from unicorn import *
from unicorn.x86_const import *
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import translate as T

ZSCO = 0x8c1; CF_OF = 0x801
# name: (bytes, flag mask to compare for a given shift count)
CASES = {
 'add':('01d8',ZSCO),'sub':('29d8',ZSCO),'adc':('11d8',ZSCO),'sbb':('19d8',ZSCO),
 'adc8':('10d8',ZSCO),'sbb8':('18d8',ZSCO),'and':('21d8',ZSCO),'neg':('f7d8',ZSCO),
 'shl':('d3e0','sh'),'shr':('d3e8','sh'),'sar':('d3f8','sh'),
 'shl8':('d2e0','sh8'),'shr8':('d2e8','sh8'),'sar8':('d2f8','sh8'),
 'imul2':('0fafc3',CF_OF),'imul3':('6bc3f9',CF_OF),'mul':('f7e3',CF_OF),'imul1':('f7eb',CF_OF),
 'shld1':('0fa4d801',0x8c1),'shrd1':('0facd801',0x8c1),'shld':('0fa5d8',0xc1),'shrd':('0fadd8',0xc1),'rcr1':('d1d8',0x801),'rcl1':('d1d0',0x801),'rcr':('d3d8',1),'rcl':('d3d0',1),'div':('f7f3',0),'idiv':('f7fb',0),'setl':('0f9cc0',ZSCO),'xchg':('87d9',ZSCO),
}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
src = ['#include "%s/runtime/cpu.h"' % os.path.abspath('.'), 'uint8_t* g_mem; void dispatch(Cpu&,uint32_t){}']
for n,(h,_) in CASES.items():
    i = next(md.disasm(bytes.fromhex(h), 0x1000))
    src.append(f'extern "C" int t_{n}(uint32_t* r){{Cpu c={{r[0],r[1],r[2],r[3],0,0,0,0,(bool)(r[4]&0x40),(bool)(r[4]&0x80),(bool)(r[4]&1),(bool)(r[4]&0x800)}};'
               f'try{{{T.Tr(i).emit(set())}}}catch(Trap&){{return 1;}}r[0]=c.eax;r[1]=c.ecx;r[2]=c.edx;r[3]=c.ebx;'
               'r[4]=(c.zf<<6)|(c.sf<<7)|c.cf|(c.of<<11);return 0;}')
os.makedirs('build', exist_ok=True); open('build/isa.cpp','w').write('\n'.join(src))
subprocess.run(['g++','-O1','-shared','-fPIC','build/isa.cpp','-o','build/isa.so'], check=True)
lib = ctypes.CDLL('build/isa.so'); random.seed(2)
edge = [0,1,2,0x7f,0x80,0xff,0x7fffffff,0x80000000,0xffffffff]
pick = lambda: random.choice(edge) if random.random()<0.4 else random.getrandbits(32)
regs = [UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX]
failed = []
for name,(h,fm) in CASES.items():
    code = bytes.fromhex(h)
    for k in range(1500):
        v = [pick() for _ in range(4)]; fl = random.getrandbits(12) & ZSCO
        uc = Uc(UC_ARCH_X86, UC_MODE_32); uc.mem_map(0x1000,0x1000); uc.mem_write(0x1000,code)
        for r,x in zip(regs,v): uc.reg_write(r,x)
        uc.reg_write(UC_X86_REG_EFLAGS, fl|2)
        r = (ctypes.c_uint32*5)(*v, fl); trapped = getattr(lib,'t_'+name)(r)
        try: uc.emu_start(0x1000, 0x1000+len(code), count=1); err = False
        except UcError: err = True
        if err or trapped:
            if err != bool(trapped): failed.append((name,v,'trap')); break
            continue
        n = v[1] & 31; m = fm
        if fm in ('sh','sh8'):
            m = ZSCO
            if n > 1: m &= ~0x800                      # OF undefined
            if fm == 'sh8' and n >= 8: m &= ~1         # CF undefined
        got = list(r); exp = [uc.reg_read(x) for x in regs]
        if got[:4] != exp or (got[4] ^ uc.reg_read(UC_X86_REG_EFLAGS)) & m:
            failed.append((name,[hex(x) for x in v],hex(fl),got,exp,hex(uc.reg_read(UC_X86_REG_EFLAGS)))); break
print(f'instruction forms: {len(CASES)}, failed: {len(failed)}'); print(failed[:8])
