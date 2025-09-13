# Retry using AIW-truncated.txt (uploaded) as plaintext source.
from pathlib import Path, re
from collections import defaultdict
import time
CHUNK_SIZE = 256
aiw_trunc = Path('/mnt/data/AIW-truncated.txt').read_bytes()
ct = Path('/mnt/data/encrypted.bin').read_bytes()
MAX_BLOCKS = len(ct)//CHUNK_SIZE + (1 if len(ct)%CHUNK_SIZE else 0)

def chf_unpermuted_for_counter(counter):
    data = (str(counter) * 1337).encode()
    S = bytearray(CHUNK_SIZE)
    for i in range(0, len(data), CHUNK_SIZE):
        chunk = bytearray(data[i:i+CHUNK_SIZE])
        if len(chunk) < CHUNK_SIZE:
            chunk += b'\0'*(CHUNK_SIZE - len(chunk))
        for j, val in enumerate(chunk):
            S[j] ^= val
    return bytes(S)

S_list = [chf_unpermuted_for_counter(b) for b in range(MAX_BLOCKS+2)]
valpos = []
for b in range(len(S_list)):
    m = defaultdict(list)
    S = S_list[b]
    for idx, v in enumerate(S):
        m[v].append(idx)
    valpos.append(m)

def try_offset(aiw_bytes, offset, max_blocks_to_use=200):
    CH = CHUNK_SIZE
    num_blocks = min(MAX_BLOCKS, max_blocks_to_use)
    candidates = [set(range(CH)) for _ in range(CH)]
    for b in range(num_blocks):
        start = offset + b*CH
        if start >= len(aiw_bytes):
            plain_block = aiw_bytes[start:]+ b'\0'*(CH - max(0, len(aiw_bytes)-start))
        else:
            plain_block = aiw_bytes[start:start+CH]
            if len(plain_block) < CH:
                plain_block += b'\0'*(CH - len(plain_block))
        ct_block = ct[b*CH:(b+1)*CH]
        if len(ct_block) < CH:
            ct_block += b'\0'*(CH - len(ct_block))
        K = bytes(x ^ y for x,y in zip(ct_block, plain_block))
        m = valpos[b]
        for i in range(CH):
            allowed = set(m.get(K[i], []))
            candidates[i] &= allowed
            if not candidates[i]:
                return None
    return candidates

best = None
start = time.time()
for off in range(0, min(1001, max(0, len(aiw_trunc) - CHUNK_SIZE))):
    cand = try_offset(aiw_trunc, off, max_blocks_to_use=40)
    if cand is None:
        continue
    singles = sum(1 for c in cand if len(c)==1)
    if best is None or singles > best[0]:
        best = (singles, off, cand)
    if time.time() - start > 25:
        break

print("best:", best)

# If best found, try refine
if best:
    _, best_off, _ = best
    cand_full = try_offset(aiw_trunc, best_off, max_blocks_to_use=MAX_BLOCKS)
    if cand_full:
        sfull = sum(1 for c in cand_full if len(c)==1)
        print("refined singletons:", sfull)
        if sfull == CHUNK_SIZE:
            perm = [list(c)[0] for c in cand_full]
            print("Recovered perm at offset", best_off)
            keystream_blocks = []
            for b in range(MAX_BLOCKS):
                start = best_off + b*CHUNK_SIZE
                if start >= len(aiw_trunc):
                    plain_block = aiw_trunc[start:]+ b'\0'*(CHUNK_SIZE - max(0, len(aiw_trunc)-start))
                else:
                    plain_block = aiw_trunc[start:start+CHUNK_SIZE]
                    if len(plain_block) < CHUNK_SIZE:
                        plain_block += b'\0'*(CHUNK_SIZE - len(plain_block))
                ct_block = ct[b*CHUNK_SIZE:(b+1)*CHUNK_SIZE]
                if len(ct_block) < CHUNK_SIZE:
                    ct_block += b'\0'*(CHUNK_SIZE - len(ct_block))
                K = bytes(x ^ y for x,y in zip(ct_block, plain_block))
                keystream_blocks.append(K)
            plain = bytearray()
            for b in range(MAX_BLOCKS):
                ks = keystream_blocks[b]
                ct_block = ct[b*CHUNK_SIZE:(b+1)*CHUNK_SIZE]
                ln = len(ct_block)
                plain.extend(bytes([ct_block[i] ^ ks[i] for i in range(ln)]))
            Path('/mnt/data/decrypted_plain.bin').write_bytes(bytes(plain))
            m = re.search(rb'watctf\{[^}]+\}', bytes(plain))
            if m:
                print("FLAG:", m.group(0).decode())
            else:
                print("No flag; sample:\n", bytes(plain)[:800].decode('utf-8',errors='replace'))
    else:
        print("No refine for best offset")
print("done, time", time.time()-start)
