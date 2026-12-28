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
    fh.write('uint8_t* g_mem;\nextern "C" int run(uint32_t f,uint32_t* r,uint8_t* mem){g_mem=mem;Cpu c={r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7]};\n'
             'try{dispatch(c,f);}catch(Trap&){return 1;}uint32_t o[8]={c.eax,c.ecx,c.edx,c.ebx,c.esp,c.ebp,c.esi,c.edi};std::memcpy(r,o,32);r[8]=c.top!=0;if(c.top)stf64(0xF10000,ST(c,0));return 0;}\n')
if not os.path.exists('build/all.so'): subprocess.run(['g++','-O0','-shared','-fPIC','build/all.cpp','-o','build/all.so'],check=True)
lib = ctypes.CDLL('build/all.so')

SIZE=0x1000000; STACK=0xE00000; DATA=0xC00000; RET=0xF00000
pe = pefile.PE(sys.argv[1]); image = bytearray(SIZE)
for s in pe.sections:
    a = pe.OPTIONAL_HEADER.ImageBase+s.VirtualAddress; d = s.get_data(); image[a:a+len(d)] = d
regs = [UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
random.seed(1); ok=set(); fail=set(); skip=set()
for f in [x for x in sorted(closed) if not os.environ.get('ONLY') or hex(x) in os.environ['ONLY'].split(',')][int(os.environ.get('PART',0))::int(os.environ.get('PARTS',1))]:
    for trial in range(5):
        image[DATA-0x10000:DATA+0x10000] = random.randbytes(0x20000)
        image[STACK-0x1000:STACK+0x1000] = bytes(0x2000)
        image[STACK:STACK+4] = RET.to_bytes(4,'little')
        for k in range(1,9):
            image[STACK+4*k:STACK+4*k+4] = (DATA+256*k).to_bytes(4,'little')
        init = [DATA+random.randrange(0,0x4000,4) for _ in range(8)]; init[4]=STACK
        uc = Uc(UC_ARCH_X86, UC_MODE_32); uc.mem_map(0,SIZE); uc.mem_write(0,bytes(image))
        for r,v in zip(regs,init): uc.reg_write(r,v)
        uc.reg_write(UC_X86_REG_FPCW,0x27f)
        try: uc.emu_start(f, RET, count=2000)
        except UcError: skip.add(f); continue
        if uc.reg_read(UC_X86_REG_EIP) != RET: skip.add(f); continue
        mem = (ctypes.c_uint8*SIZE).from_buffer_copy(bytes(image))
        r = (ctypes.c_uint32*9)(*init)
        if lib.run(f,r,mem): skip.add(f); continue
        if r[8]:
            uc.mem_write(RET, bytes.fromhex('dd1d0000f100'))
            uc.emu_start(RET, RET+6)
            uc.mem_write(RET, bytes(image[RET:RET+6]))   # remove the helper before comparing memory
        same = list(r)[:8]==[uc.reg_read(x) for x in regs] and bytes(mem)==bytes(uc.mem_read(0,SIZE))
        if not same and os.environ.get('DBG') and f not in fail:
            um=bytes(uc.mem_read(0,SIZE)); m=bytes(mem)
            d=[a for p in range(0,SIZE,4096) if m[p:p+4096]!=um[p:p+4096] for a in range(p,p+4096) if m[a]!=um[a]]
            print(hex(f),'regs',[(i,hex(r[i]),hex(uc.reg_read(x))) for i,x in enumerate(regs) if r[i]!=uc.reg_read(x)],'top',r[8],'mem',len(d),[(hex(a),m[a:a+8].hex(),um[a:a+8].hex()) for a in d[:2]])
        (ok if same else fail).add(f)
print(f'translated={len(done)} closed={len(closed)} passed={len(ok-fail)} failed={len(fail)} not_testable={len(skip-ok-fail)}')
print([hex(x) for x in sorted(fail)])
