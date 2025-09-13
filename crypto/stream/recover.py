# Blind-ish recovery: for each offset 0..1000, compute K_b for first NB blocks (e.g., 200),
# build counts matrix counts[i][j] = number of b where S_list[b][j] == K_b[i].
# Then derive a permutation by greedy maximum matching and attempt decryption.
from pathlib import Path
from collections import defaultdict, Counter
import time, re

CHUNK_SIZE = 256
aiw = Path('/mnt/data/AIW.txt').read_bytes()
ct = Path('/mnt/data/encrypted.bin').read_bytes()
MAX_BLOCKS = len(ct)//CHUNK_SIZE + (1 if len(ct)%CHUNK_SIZE else 0)
NB = min(200, MAX_BLOCKS)  # number of blocks to use for stats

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

S_list = [chf_unpermuted_for_counter(b) for b in range(NB+2)]

start_time = time.time()
best_result = None

for off in range(0, 1001):
    # build K_list for blocks 0..NB-1, using plaintext from aiw at offset+ b*CHUNK_SIZE
    K_list = []
    ok = True
    for b in range(NB):
        start = off + b*CHUNK_SIZE
        if start >= len(aiw):
            # pad zeros beyond EOF
            plain_block = aiw[start:]+ b'\0'*(CHUNK_SIZE - max(0, len(aiw)-start))
        else:
            plain_block = aiw[start:start+CHUNK_SIZE]
            if len(plain_block) < CHUNK_SIZE:
                plain_block += b'\0'*(CHUNK_SIZE - len(plain_block))
        ct_block = ct[b*CHUNK_SIZE:(b+1)*CHUNK_SIZE]
        if len(ct_block) < CHUNK_SIZE:
            ct_block += b'\0'*(CHUNK_SIZE - len(ct_block))
        K = bytes(x ^ y for x,y in zip(ct_block, plain_block))
        K_list.append(K)
    # build counts matrix: for each i (0..255), j (0..255), count matches across b where S_list[b][j] == K_list[b][i]
    counts = [[0]*CHUNK_SIZE for _ in range(CHUNK_SIZE)]
    for b in range(NB):
        S = S_list[b]
        K = K_list[b]
        # for each i, increment counts[i][j] for j where S[j]==K[i]
        # build value->positions for S
        valpos = defaultdict(list)
        for j,val in enumerate(S):
            valpos[val].append(j)
        for i in range(CHUNK_SIZE):
            for j in valpos.get(K[i], []):
                counts[i][j] += 1
    # Greedy matching: for i in sorted by max count descending, assign best available j
    assigned_j = set()
    perm = [-1]*CHUNK_SIZE
    order = sorted(range(CHUNK_SIZE), key=lambda i: max(counts[i]), reverse=True)
    for i in order:
        # find best j not used
        j_candidates = sorted(range(CHUNK_SIZE), key=lambda j: counts[i][j], reverse=True)
        for j in j_candidates:
            if j not in assigned_j:
                perm[i] = j
                assigned_j.add(j)
                break
    if -1 in perm:
        continue
    # Evaluate score: total matches = sum(counts[i][perm[i]])
    total = sum(counts[i][perm[i]] for i in range(CHUNK_SIZE))
    # Keep best few offsets
    if best_result is None or total > best_result[0]:
        best_result = (total, off, perm, K_list)
    # time guard
    if time.time() - start_time > 80:
        break

print("Best candidate:", best_result[0], "offset", best_result[1])
# Try decrypting with best candidate: compute keystream blocks via K_list and perm mapping
if best_result:
    total, off, perm, K_list = best_result
    # We can reconstruct keystream blocks: K_b = keystream (already equals permuted S_list[b])
    # So keystream for block b should equal K_list[b]
    # Use K_list for first NB blocks, but for further blocks we can compute keystream as follows:
    # For block b >= NB, we can compute keystream by permuting S_list[b] according to shared_key: ks[i] = S_list[b][perm[i]]
    # Build inverse perm? perm maps output index i -> source j (shared_key[i]=j). So ks[i] = S_list[b][perm[i]]
    keystream_blocks = []
    for b in range(MAX_BLOCKS):
        if b < NB:
            ks = K_list[b]
        else:
            S = chf_unpermuted_for_counter(b)
            ks = bytes(S[perm[i]] for i in range(CHUNK_SIZE))
        keystream_blocks.append(ks)
    # decrypt whole ciphertext
    plain = bytearray()
    for b in range(MAX_BLOCKS):
        ks = keystream_blocks[b]
        ct_block = ct[b*CHUNK_SIZE:(b+1)*CHUNK_SIZE]
        ln = len(ct_block)
        plain.extend(bytes([ct_block[i] ^ ks[i] for i in range(ln)]))
    plain_bytes = bytes(plain)
    Path('/mnt/data/decrypted_blind.bin').write_bytes(plain_bytes)
    m = re.search(rb'watctf\{[^}]+\}', plain_bytes)
    if m:
        print("FLAG:", m.group(0).decode())
    else:
        print("No flag found in blind decryption; sample plaintext head:")
        print(plain_bytes[:800].decode('utf-8', errors='replace'))
else:
    print("No candidate produced.")
