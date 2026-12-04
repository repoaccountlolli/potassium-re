import pefile, re, json, collections, sys, time
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

P = r'C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe'
OUT = r'C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r3\walk_result.json'
pe = pefile.PE(P)
IB = pe.OPTIONAL_HEADER.ImageBase
RAW = pe.__data__
SECS = pe.sections
text = [s for s in SECS if s.Name.startswith(b'.text')][0]
code = text.get_data()[:text.Misc_VirtualSize]
BASE = IB + text.VirtualAddress


def read_va(va, n):
    rva = va - IB
    for s in SECS:
        vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsz:
            off = rva - s.VirtualAddress
            out = bytearray(n)
            for k in range(n):
                o = off + k
                if o < s.SizeOfRawData:
                    out[k] = RAW[s.PointerToRawData + o]
            return bytes(out)
    return None


def fam(name):
    if name is None:
        return None
    m = re.match(r'^r(\d+)[bwd]?$', name)
    if m:
        return 'r' + m.group(1)
    for a in 'abcd':
        if name in (a + 'l', a + 'h', a + 'x', 'e' + a + 'x', 'r' + a + 'x'):
            return 'r' + a + 'x'
    for a in ('si', 'di', 'bp', 'sp'):
        if name in (a, 'e' + a, 'r' + a, a + 'l'):
            return 'r' + a
    m = re.match(r'^(x|y|z)mm(\d+)$', name)
    if m:
        return 'v' + m.group(2)
    return name


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

XORS = ('xor', 'pxor', 'vpxor', 'vxor')
ARITH = ('add', 'sub')

WIN = collections.deque(maxlen=256)
xors = []
arith_c4 = []
loops = []
stats = collections.Counter()
t0 = time.time()


def classify_writer(w):
    d = {'va': hex(w['va']), 'insn': w['text']}
    if w['rip'] is not None:
        b = read_va(w['rip'], w['memsz'] or 1)
        d['kind'] = 'rip-mem'
        d['addr'] = hex(w['rip'])
        d['bytes'] = b.hex() if b else None
        d['c4'] = bool(b) and all(x == 0xC4 for x in b)
        return d
    if w['imm'] is not None:
        d['kind'] = 'imm'
        d['imm'] = w['imm']
        d['c4'] = (w['imm'] & 0xFF) == 0xC4
        return d
    if w['memnr']:
        d['kind'] = 'indirect-mem'
        d['c4'] = None
        return d
    d['kind'] = 'computed'
    d['c4'] = None
    return d


def walk(insn_iter):
    for ins in insn_iter:
        va = ins.address
        mnem = ins.mnemonic
        ops = ins.operands
        r_read, r_write = ins.regs_access()
        wfams = set(fam(ins.reg_name(r)) for r in r_write)
        rip = None
        memsz = None
        memnr = False
        imm = None
        for idx, op in enumerate(ops):
            if op.type == X86_OP_MEM:
                if op.mem.base == X86_REG_RIP:
                    rip = va + ins.size + op.mem.disp
                    memsz = op.size if op.size else None
                else:
                    memnr = True
            if op.type == X86_OP_IMM and idx == len(ops) - 1:
                imm = op.imm & 0xFFFFFFFFFFFFFFFF
        rec = {'va': va, 'mnem': mnem, 'text': f'{mnem} {ins.op_str}',
               'wfams': wfams, 'rip': rip, 'memsz': memsz,
               'memnr': memnr, 'imm': imm}
        stats['insns'] += 1

        if mnem.startswith(XORS):
            regs = [op for op in ops if op.type == X86_OP_REG]
            mems = [op for op in ops if op.type == X86_OP_MEM]
            imms = [op for op in ops if op.type == X86_OP_IMM]
            if mems and regs and ops[0].type == X86_OP_MEM:
                shape = 'mem,reg'
            elif mems and regs:
                shape = 'reg,mem'
            elif len(regs) == 2:
                shape = 'reg,reg'
            elif len(regs) == 3:
                shape = 'reg,reg,reg'
            elif imms:
                shape = 'reg,imm'
            else:
                shape = 'other'
            if shape == 'reg,reg' and ops[0].reg == ops[1].reg:
                stats['zero_idiom'] += 1
            else:
                e = {'va': hex(va), 'insn': rec['text'], 'shape': shape, 'mnem': mnem}
                if mems:
                    m = mems[0]
                    if m.mem.base == X86_REG_RIP:
                        sz = m.size or (16 if mnem.endswith('pxor') else 8)
                        b = read_va(rip, sz)
                        e['mem_key'] = {'kind': 'rip-mem', 'addr': hex(rip), 'size': sz,
                                        'bytes': b.hex() if b else None,
                                        'c4': bool(b) and all(x == 0xC4 for x in b)}
                    else:
                        e['mem_key'] = {'kind': 'indirect-mem', 'c4': None}
                if shape in ('mem,reg', 'reg,reg', 'reg,reg,reg'):
                    src_op = ops[2] if shape == 'reg,reg,reg' else ops[1]
                    if src_op.type == X86_OP_REG:
                        sf = fam(ins.reg_name(src_op.reg))
                        e['src_reg'] = ins.reg_name(src_op.reg)
                        found = None
                        for w in reversed(WIN):
                            if sf in w['wfams']:
                                found = w
                                break
                        if found is None:
                            e['src_writer'] = {'kind': 'no-writer-in-256'}
                        else:
                            e['src_writer'] = classify_writer(found)
                if shape == 'reg,imm':
                    e['imm'] = imms[0].imm
                xors.append(e)
                stats['xor_' + shape] += 1
        if mnem in ARITH and len(ops) == 2 and ops[1].type == X86_OP_IMM:
            if (ops[1].imm & 0xFF) == 0xC4:
                arith_c4.append({'va': hex(va), 'insn': rec['text'], 'opsize': ops[0].size})
        if ins.group(CS_GRP_JUMP) and ops and ops[0].type == X86_OP_IMM:
            tgt = ops[0].imm
            if tgt < va and va - tgt <= 256:
                body = [w for w in WIN if w['va'] >= tgt]
                body.append(rec)
                has_x = [w['text'] for w in body if w['mnem'].startswith(XORS)]
                has_r = [w['text'] for w in body if w['mnem'] in ('rol', 'ror')]
                if has_x or has_r:
                    loops.append({'head': hex(tgt), 'tail': hex(va), 'n': len(body),
                                  'xor': has_x, 'rot': has_r,
                                  'body': [(hex(w['va']), w['text']) for w in body]})
        WIN.append(rec)


walk(md.disasm(code, BASE))
print('done', round(time.time() - t0, 1), 's', dict(stats))
small = [l for l in loops if l['n'] <= 24 and l['xor']]
json.dump({'xors': xors, 'arith_c4': arith_c4, 'loops_small_xor': small,
           'loops_all_count': len(loops), 'stats': dict(stats)},
          open(OUT, 'w'), default=str)
print('xors', len(xors), 'arith_c4', len(arith_c4), 'loops_all', len(loops), 'small_xor_loops', len(small))
