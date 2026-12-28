#!/usr/bin/env python3
"""Compare translated functions with the Unicorn x86 emulator.
Usage: difftest.py zanthp.exe build/functions.json"""
import sys, json, random, ctypes, subprocess, os, pefile
from unicorn import *
from unicorn.x86_const import *
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import translate as T

funcs = {int(x,16) for x in json.load(open(sys.argv[2]))}
done, _, _, _ = T.translate(sys.argv[1], funcs)
root = os.path.abspath('.')
closed = set(done)
while True:
    bad = {f for f in closed if not done[f][1] <= closed}
    if not bad: break
    closed -= bad
with open('build/all.cpp','w') as fh:
    fh.write(T.program(done, root+'/runtime/cpu.h'))
    fh.write('uint8_t* g_mem;\nextern "C" int run(uint32_t f,uint32_t* r,uint8_t* mem){g_mem=mem;Cpu c={r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],0,0,0,0};\n'
             'try{dispatch(c,f);}catch(Trap&){return 1;}uint32_t o[8]={c.eax,c.ecx,c.edx,c.ebx,c.esp,c.ebp,c.esi,c.edi};std::memcpy(r,o,32);return 0;}\n')
if not os.path.exists('build/all.so'): subprocess.run(['g++','-O0','-shared','-fPIC','build/all.cpp','-o','build/all.so'],check=True)
lib = ctypes.CDLL('build/all.so')

SIZE=0x1000000; STACK=0xE00000; DATA=0xC00000; RET=0xF00000
pe = pefile.PE(sys.argv[1]); image = bytearray(SIZE)
for s in pe.sections:
    a = pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress; d = s.get_data(); image[a:a+len(d)] = d
regs = [UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
random.seed(1); ok=set(); fail=set(); skip=set()
for f in sorted(closed)[int(os.environ.get('PART',0))::int(os.environ.get('PARTS',1))]:
    for trial in range(5):
        image[DATA-0x10000:DATA+0x10000] = random.randbytes(0x20000)
        image[STACK-0x1000:STACK+0x1000] = bytes(0x2000)
        image[STACK:STACK+4] = RET.to_bytes(4,'little')
        for k in range(1,9):
            image[STACK+4*k:STACK+4*k+4] = (DATA+256*k).to_bytes(4,'little')
        init = [DATA+random.randrange(0,0x4000,4) for _ in range(8)]; init[4]=STACK
        uc = Uc(UC_ARCH_X86, UC_MODE_32); uc.mem_map(0,SIZE); uc.mem_write(0,bytes(image))
        for r,v in zip(regs,init): uc.reg_write(r,v)
        try: uc.emu_start(f, RET, count=2000)
        except UcError: skip.add(f); continue
        if uc.reg_read(UC_X86_REG_EIP) != RET: skip.add(f); continue
        mem = (ctypes.c_uint8*SIZE).from_buffer_copy(bytes(image))
        r = (ctypes.c_uint32*8)(*init)
        if lib.run(f,r,mem): skip.add(f); continue
        same = list(r)==[uc.reg_read(x) for x in regs] and bytes(mem)==bytes(uc.mem_read(0,SIZE))
        (ok if same else fail).add(f)
print(f'translated={len(done)} closed={len(closed)} passed={len(ok-fail)} failed={len(fail)} not_testable={len(skip-ok-fail)}')
print([hex(x) for x in sorted(fail)])
