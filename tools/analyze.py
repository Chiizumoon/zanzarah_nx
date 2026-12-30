#!/usr/bin/env python3
"""Find function entry points and imports in the user's own zanthp.exe.
Usage: analyze.py zanthp.exe outdir   (needs pefile, capstone)"""
import sys, os, json, pefile, capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

pe = pefile.PE(sys.argv[1]); out = sys.argv[2]; os.makedirs(out, exist_ok=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = pe.sections[0]
lo = base + text.VirtualAddress
# RenderWare keeps hand-written routines in a second code section right after .text
last = max((s for s in pe.sections if s.Characteristics & 0x20000000), key=lambda s: s.VirtualAddress)
code = pe.get_memory_mapped_image()[text.VirtualAddress:last.VirtualAddress + last.Misc_VirtualSize]
hi = lo + len(code)

iat = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for i in d.imports:
        iat[i.address] = (d.dll.decode(), i.name.decode() if i.name else f"ord{i.ordinal}")

def starts_function(v):
    o = v - lo
    return v % 16 == 0 or (o >= 5 and (code[o-1] in (0xc3, 0xcc, 0x90) or code[o-3] == 0xc2 or code[o-5] == 0xe9))

# seeds: entry point + every dword in data sections that points into .text
seeds = {base + pe.OPTIONAL_HEADER.AddressOfEntryPoint}
for s in pe.sections[1:]:
    if s.Name.startswith(b'.rsrc'): continue
    b = s.get_data()
    for o in range(0, len(b) - 3, 4):
        v = int.from_bytes(b[o:o+4], 'little')
        if lo <= v < hi and starts_function(v): seeds.add(v)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
funcs, seen, used, tables = set(), {}, {}, {}
unresolved = 0

def walk(start):
    """Recursive descent from one entry point."""
    global unresolved
    todo = [start]
    while todo:
        f = todo.pop()
        if f in funcs or not lo <= f < hi: continue
        funcs.add(f); blocks = [f]
        while blocks:
            a = blocks.pop()
            while lo <= a < hi and a not in seen:
                ins = next(md.disasm(code[a-lo:a-lo+16], a, 1), None)
                if not ins: break
                seen[a] = ins.size
                jump = ins.group(capstone.CS_GRP_JUMP); call = ins.group(capstone.CS_GRP_CALL)
                for n, op in enumerate(ins.operands):
                    if op.type == X86_OP_MEM and op.mem.disp in iat:
                        used[op.mem.disp] = used.get(op.mem.disp, 0) + 1
                    # function address taken as an immediate (callbacks, vtables)
                    if op.type == X86_OP_IMM and not (jump or call):
                        v = op.imm & 0xffffffff
                        if lo <= v < hi and starts_function(v): todo.append(v)
                op = ins.operands[0] if ins.operands else None
                if (jump or call) and op:
                    if op.type == X86_OP_IMM:
                        (todo if call else blocks).append(op.imm)
                    elif op.type == X86_OP_MEM and op.mem.disp in iat:
                        pass
                    elif (jump and op.type == X86_OP_MEM and op.mem.scale == 4
                          and lo <= op.mem.disp < hi):
                        t, targets = op.mem.disp, []
                        while t + 4 <= hi:
                            v = int.from_bytes(code[t-lo:t-lo+4], 'little')
                            if not lo <= v < hi: break
                            targets.append(v); t += 4
                        tables[a] = (op.mem.disp, targets); blocks += targets
                    else:
                        unresolved += 1
                if ins.mnemonic in ('jmp', 'ret', 'retf', 'int3'): break
                a += ins.size

for x in sorted(seeds): walk(x)
strong = len(funcs)

def covered_map():
    m = bytearray(len(code))
    for a, n in seen.items(): m[a-lo:a-lo+n] = b'\1' * n
    for t, targets in tables.values(): m[t-lo:t-lo+4*len(targets)] = b'\1' * (4*len(targets))
    return m

# pointers kept in tables (static initialisers in .data, jump tables inside .text).
# Accept any target that does not fall in the middle of an already decoded instruction.
def mid_instruction():
    mid = set()
    for x, n in seen.items(): mid.update(range(x+1, x+n))
    return mid

pointers = set()
for sec in pe.sections[1:]:
    if sec.Name.startswith(b'.rsrc'): continue
    b = sec.get_data()
    pointers.update(int.from_bytes(b[o:o+4], 'little') for o in range(0, len(b)-3, 4))
word = lambda o: int.from_bytes(code[o:o+4], 'little')
for o in range(0, len(code)-7):
    if lo <= word(o) < hi and lo <= word(o+4) < hi: pointers.update((word(o), word(o+4)))
mid = mid_instruction()
for v in sorted(pointers):
    if lo <= v < hi and v not in mid and v not in funcs: walk(v)

# lower-confidence pass: aligned, uncovered, preceded by padding or ret
m = covered_map()
for o in range(16, len(code), 16):
    if not m[o] and not seen.get(lo+o) and code[o] not in (0x00, 0x90, 0xcc) \
       and (code[o-1] in (0x90, 0xcc, 0xc3) or code[o-3] == 0xc2):
        walk(lo+o); m = covered_map() if lo+o in funcs else m

m = covered_map()
pad = sum(1 for o in range(len(code)) if not m[o] and code[o] in (0x90, 0xcc))
stats = dict(functions_from_references=strong, functions_from_gap_scan=len(funcs)-strong,
             instructions=len(seen), switch_tables=len(tables),
             text_coverage=round(sum(m)/len(code), 3), padding=round(pad/len(code), 3),
             unresolved_indirect=unresolved, imports=len(iat))
json.dump(sorted(map(hex, funcs)), open(f"{out}/functions.json", "w"))
with open(f"{out}/imports.md", "w") as fh:
    fh.write("| DLL | Function | Call sites |\n|---|---|---|\n")
    for addr, (dll, n) in sorted(iat.items(), key=lambda x: x[1]):
        fh.write(f"| {dll} | `{n}` | {used.get(addr, 0)} |\n")
print(json.dumps(stats))
