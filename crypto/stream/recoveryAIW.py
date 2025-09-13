# I'll run a robust recovery using the exact AIW.txt (uploaded) and encrypted.bin.
# This will try offsets 0..1000 and attempt to recover the shared permutation by intersecting candidates
# across many counters. If a full permutation is found, it will decrypt and search for the flag.
from pathlib import Path
from collections import defaultdict
import time, sys, gc, re

CHUNK_SIZE = 256
aiw = Path('/mnt/data/AIW.txt').read_bytes()
ct = Path('/mnt/data/encrypted.bin').read_bytes()
MAX_BLOCKS = len(ct)//CHUNK_SIZE + (1 if len(ct)%CHUNK_SIZE else 0)
print("AIW len", len(aiw), "CT len", len(ct), "blocks", MAX_BLOCKS)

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

# Precompute S_list for necessary counters
S_list = [chf_unpermuted_for_counter(b) for b in range(MAX_BLOCKS+2)]
print("Computed S_list for", len(S_list), "counters")

# Precompute value->positions map for each S_list[b]
valpos = []
for b in range(len(S_list)):
    m = defaultdict(list)
    S = S_list[b]
    for idx, v in enumerate(S):
        m[v].append(idx)
    valpos.append(m)

start_time = time.time()

def try_offset(offset, max_blocks_to_use=300):
    CH = CHUNK_SIZE
    num_blocks = min(MAX_BLOCKS, max_blocks_to_use)
    candidates = [set(range(CH)) for _ in range(CH)]
    # iterate blocks
    for b in range(num_blocks):
        # plain block from aiw starting at offset + b*CHUNK_SIZE
        start = offset + b*CH
        if start >= len(aiw):
            plain_block = aiw[start:]+ b'\0'*(CH - max(0, len(aiw)-start))
        else:
            plain_block = aiw[start:start+CH]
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

# Search offsets, first pass using fewer blocks for speed
best = None
for off in range(0, 1001):
    cand = try_offset(off, max_blocks_to_use=40)
    if cand is None:
        continue
    singles = sum(1 for c in cand if len(c)==1)
    if best is None or singles > best[0]:
        best = (singles, off, cand)
    if singles == CHUNK_SIZE:
        print("Found full permutation at offset", off)
        break
    # time guard
    if time.time() - start_time > 30:
        break

print("Best candidate after quick pass:", best[0], "offset", best[1])

# Refine best offset fully
if best:
    _, best_off, _ = best
    print("Refining offset", best_off)
    cand_full = try_offset(best_off, max_blocks_to_use=MAX_BLOCKS)
    if cand_full:
        singles_full = sum(1 for c in cand_full if len(c)==1)
        print("Singletons in full refine:", singles_full)
        if singles_full == CHUNK_SIZE:
            perm = [list(c)[0] for c in cand_full]
            if len(set(perm)) == CHUNK_SIZE:
                print("Recovered permutation at offset", best_off)
                # build keystream blocks and decrypt
                keystream_blocks = []
                for b in range(MAX_BLOCKS):
                    start = best_off + b*CHUNK_SIZE
                    if start >= len(aiw):
                        plain_block = aiw[start:]+ b'\0'*(CHUNK_SIZE - max(0, len(aiw)-start))
                    else:
                        plain_block = aiw[start:start+CHUNK_SIZE]
                        if len(plain_block) < CHUNK_SIZE:
                            plain_block += b'\0'*(CHUNK_SIZE - len(plain_block))
                    ct_block = ct[b*CHUNK_SIZE:(b+1)*CHUNK_SIZE]
                    if len(ct_block) < CHUNK_SIZE:
                        ct_block += b'\0'*(CHUNK_SIZE - len(ct_block))
                    K = bytes(x ^ y for x,y in zip(ct_block, plain_block))
                    keystream_blocks.append(K)
                # decrypt
                plain = bytearray()
                for b in range(MAX_BLOCKS):
                    ks = keystream_blocks[b]
                    ct_block = ct[b*CHUNK_SIZE:(b+1)*CHUNK_SIZE]
                    ln = len(ct_block)
                    plain.extend(bytes([ct_block[i] ^ ks[i] for i in range(ln)]))
                plain_bytes = bytes(plain)
                Path('/mnt/data/decrypted_plain.bin').write_bytes(plain_bytes)
                m = re.search(rb'watctf\{[^}]+\}', plain_bytes)
                if m:
                    print("FLAG:", m.group(0).decode())
                else:
                    print("No flag found; printing sample:")
                    print(plain_bytes[:800].decode('utf-8', errors='replace'))
            else:
                print("Permutation recovered had duplicates.")
        else:
            print("Could not get full singletons:", singles_full)
    else:
        print("Refinement failed; no mapping for full blocks at offset", best_off)

print("Time elapsed:", time.time()-start_time)
