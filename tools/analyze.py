#!/usr/bin/env python3
"""Find function entry points and imports in the user's own zanthp.exe.
Usage: analyze.py zanthp.exe outdir   (needs pefile, capstone)"""
import sys, os, json, pefile, capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

pe = pefile.PE(sys.argv[1]); out = sys.argv[2]; os.makedirs(out, exist_ok=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = pe.sections[0]
lo = base + text.VirtualAddress
code = text.get_data()[:text.Misc_VirtualSize]; hi = lo + len(code)

iat = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for i in d.imports:
        iat[i.address] = (d.dll.decode(), i.name.decode() if i.name else f"ord{i.ordinal}")

# seeds: entry point + every dword in data sections that points into .text
seeds = {base + pe.OPTIONAL_HEADER.AddressOfEntryPoint}
for s in pe.sections[1:]:
    if s.Name.startswith(b'.rsrc'): continue
    b = s.get_data()
    for o in range(0, len(b) - 3, 4):
        v = int.from_bytes(b[o:o+4], 'little')
        if lo <= v < hi and v % 16 == 0: seeds.add(v)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
funcs, todo, seen, used, indirect = set(), list(seeds), set(), {}, 0
while todo:
    f = todo.pop()
    if f in funcs: continue
    funcs.add(f); blocks = [f]
    while blocks:
        a = blocks.pop()
        while lo <= a < hi and a not in seen:
            ins = next(md.disasm(code[a-lo:a-lo+16], a, 1), None)
            if not ins: break
            seen.add(a)
            op = ins.operands[0] if ins.operands else None
            if op and op.type == X86_OP_MEM and op.mem.disp in iat:
                used[op.mem.disp] = used.get(op.mem.disp, 0) + 1
            jump = ins.group(capstone.CS_GRP_JUMP); call = ins.group(capstone.CS_GRP_CALL)
            if (jump or call) and op:
                if op.type == X86_OP_IMM:
                    (todo if call else blocks).append(op.imm)
                elif not (op.type == X86_OP_MEM and op.mem.disp in iat):
                    indirect += 1
            if ins.mnemonic in ('jmp', 'ret', 'retn', 'int3'): break
            a += ins.size

covered = 0
for a in seen:
    covered += next(md.disasm(code[a-lo:a-lo+16], a, 1)).size
stats = dict(functions=len(funcs), instructions=len(seen),
             text_coverage=round(covered/len(code), 3),
             indirect_jumps_calls=indirect, imports=len(iat))
json.dump(sorted(map(hex, funcs)), open(f"{out}/functions.json", "w"))
with open(f"{out}/imports.md", "w") as fh:
    fh.write("| DLL | Function | Call sites |\n|---|---|---|\n")
    for addr, (dll, n) in sorted(iat.items(), key=lambda x: x[1]):
        fh.write(f"| {dll} | `{n}` | {used.get(addr, 0)} |\n")
print(json.dumps(stats))
