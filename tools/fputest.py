#!/usr/bin/env python3
"""x87 instruction sequences against Unicorn, 53-bit precision. No game files needed."""
import os, sys, random, struct, math, subprocess, ctypes, capstone
from unicorn import *
from unicorn.x86_const import *
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import translate as T
A,B,AB = 'dd06','dd4608','dd4608 dd06'   # fld a / fld b / both (st0=a, st1=b)
OUT = 'dd5e40'                           # fstp qword [esi+64]
C = {}
for n,h in dict(faddp='dec1',fmulp='dec9',fsubp='dee9',fsubrp='dee1',fdivp='def9',fdivrp='def1',
    fadd01='d8c1',fsub01='d8e1',fsubr01='d8e9',fdiv01='d8f1',fdivr01='d8f9',
    fsub10='dce9 d9c9',fsubr10='dce1 d9c9',fdiv10='dcf9 d9c9',fdivr10='dcf1 d9c9',fxch='d9c9',fld_st1='d9c1',fst_st1='ddd9').items():
    C[n] = f'{AB} {h} {OUT}'
for n,h in dict(m32add='d84618',m32sub='d86618',m32subr='d86e18',m32div='d87618',m32divr='d87e18',m64mul='dc4e08',m64sub='dc6608',
    i32add='da4610',i32sub='da6610',i32mul='da4e10',i32div='da7610',chs='d9e0',abs='d9e1').items():
    C[n] = f'{A} {h} {OUT}'
C.update({'sqrt':f'{A} d9e1 d9fa {OUT}','fild32':f'db4610 {OUT}','fild16':f'df4610 {OUT}','fild64':f'df2e {OUT}',
  'fst32':f'{A} d95e40','fist32':f'{A} db5e40','fist16':f'{A} df5e40','fist64':f'{A} df7e40','ftol_trunc':f'd96e14 {A} df7e40',
  'sin':f'{A} d9fe {OUT}','cos':f'{A} d9ff {OUT}','patan':f'{AB} d9f3 {OUT}','consts':f'd9e8 d9eb dec1 d9ee dec1 {OUT}',
  'fcom':f'{AB} d8d9 dfe0 9e','fcompp':f'{AB} ded9 dfe0','fcom_m':f'{A} d85618 dfe0','ftst':f'{A} d9e4 dfe0'})
APPROX = {'sin','cos','patan'}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
src = ['#include "%s/runtime/cpu.h"' % os.path.abspath('.'), 'uint8_t* g_mem; void dispatch(Cpu&,uint32_t){}']
for n,h in C.items():
    b = bytes.fromhex(h.replace(' ',''))
    body = ''.join(T.Tr(i).emit(set()) for i in md.disasm(b,0x1000))
    src.append(f'extern "C" void t_{n}(uint32_t* r,uint8_t* mem){{g_mem=mem;Cpu c={{}};c.esi=0x2000;c.eax=r[0];{body}r[0]=c.eax;}}')
os.makedirs('build',exist_ok=True); open('build/fpu.cpp','w').write('\n'.join(src))
subprocess.run(['g++','-O0','-shared','-fPIC','build/fpu.cpp','-o','build/fpu.so'],check=True)
lib = ctypes.CDLL('build/fpu.so'); random.seed(4)
def num():
    return random.choice([0.0,1.0,-1.0,0.5,1.5,2.5,-2.5,1e10,-7.0, random.uniform(-1e4,1e4), random.uniform(-1,1)])
failed=[]
for n,h in C.items():
    code = bytes.fromhex(h.replace(' ',''))
    for k in range(300):
        a,b = num(),num()
        if 'ist' in n or 'trunc' in n: a = random.choice([a,3e9,-3e9,70000.5])
        data = bytearray(128); struct.pack_into('<ddiHxxf',data,0,a,b,random.randrange(-1000,1000),0x0e7f,random.uniform(-100,100))
        if n=='fild64': struct.pack_into('<q',data,0,random.randrange(-2**62,2**62))
        uc = Uc(UC_ARCH_X86,UC_MODE_32); uc.mem_map(0,0x4000); uc.mem_write(0x1000,code); uc.mem_write(0x2000,bytes(data))
        uc.reg_write(UC_X86_REG_FPCW,0x27f); uc.reg_write(UC_X86_REG_ESI,0x2000)
        uc.emu_start(0x1000,0x1000+len(code))
        mem = (ctypes.c_uint8*0x4000)(); mem[0x2000:0x2080] = bytes(data)
        r = (ctypes.c_uint32*1)(0); getattr(lib,'t_'+n)(r,mem)
        got, exp = bytes(mem[0x2040:0x2048]), bytes(uc.mem_read(0x2040,8))
        if n in APPROX: same = math.isclose(*[struct.unpack('<d',x)[0] for x in (got,exp)],rel_tol=1e-12,abs_tol=1e-12)
        else: same = got==exp
        if 'com' in n or n=='ftst': same = same and (r[0]&0x4500)==(uc.reg_read(UC_X86_REG_EAX)&0x4500)
        if not same: failed.append((n,a,b,got.hex(),exp.hex())); break
print(f'x87 sequences: {len(C)}, failed: {len(failed)}'); print(failed[:10])
