# burris_flag_finder.py
# Python 3, no extra libs required
import string
from collections import Counter
from itertools import product

CIPHER = "vzyyrpf1zazz0piphoedxpvt2fu9i518$9_9f_php_vr"
MAX_KEY_LEN = 5   # set to 6 if you want to try one more length (slower)
TOP_N = 40        # how many best-scoring candidates to show

# ---------- helpers ----------
def atbash(s):
    out=[]
    for ch in s:
        if 'a'<=ch<='z':
            out.append(chr(122-(ord(ch)-97)))
        elif 'A'<=ch<='Z':
            out.append(chr(90-(ord(ch)-65)))
        else:
            out.append(ch)
    return ''.join(out)

def rot13(s):
    out=[]
    for ch in s:
        if 'a'<=ch<='z':
            out.append(chr((ord(ch)-97+13)%26+97))
        elif 'A'<=ch<='Z':
            out.append(chr((ord(ch)-65+13)%26+65))
        else:
            out.append(ch)
    return ''.join(out)

def vigenere_decrypt(cipher, key):
    res=[]; ki=0
    k_lower = key.lower()
    for ch in cipher:
        if ch.isalpha():
            shift = ord(k_lower[ki % len(k_lower)]) - 97
            if ch.islower():
                res.append(chr((ord(ch)-97 - shift) % 26 + 97))
            else:
                res.append(chr((ord(ch)-65 - shift) % 26 + 65))
            ki += 1
        else:
            res.append(ch)
    return ''.join(res)

# english scoring
freq = {'e':12,'t':9,'a':8,'o':8,'i':7,'n':7,'s':6,'r':6,'h':6,'l':4,'d':4,'c':3,'u':3,'m':2,'f':2,'y':2,'w':2,'g':2,'p':2,'b':1,'v':1,'k':1}
def score_english(s):
    s = s.lower()
    return sum(freq.get(ch,0) for ch in s) + 5*int("watctf" in s) + 20*int("watctf{" in s) + 6*int("flag" in s)

# ---------- try simple transforms ----------
candidates = []
transforms = [('orig', CIPHER), ('atbash', atbash(CIPHER)), ('rot13', rot13(CIPHER))]
for name, text in transforms:
    # score direct
    candidates.append((score_english(text), f"{name} (no key)", text))
    # single ROTs (for letters)
    for n in range(26):
        out = []
        for ch in text:
            if 'a'<=ch<='z':
                out.append(chr((ord(ch)-97 + n) % 26 + 97))
            elif 'A'<=ch<='Z':
                out.append(chr((ord(ch)-65 + n) % 26 + 65))
            else:
                out.append(ch)
        out = ''.join(out)
        candidates.append((score_english(out), f"{name} ROT+{n}", out))

# ---------- Vigenere brute force on each transform ----------
alphabet = string.ascii_lowercase
for name, text in transforms:
    print("Brute Vigenere on transform:", name)
    for L in range(1, MAX_KEY_LEN+1):
        # iterate keys lexicographically; heavy when L large
        for tup in product(alphabet, repeat=L):
            key = ''.join(tup)
            pt = vigenere_decrypt(text, key)
            sc = score_english(pt)
            if sc > 40 or "watctf" in pt or "flag" in pt:   # heuristics to keep candidates manageable
                candidates.append((sc, f"{name} VIG key={key}", pt))
    print("  done keylen up to", MAX_KEY_LEN)

# ---------- show top candidates ----------
candidates.sort(reverse=True, key=lambda x: x[0])
print("\nTop candidates (score, method, plaintext):")
for sc,method,pt in candidates[:TOP_N]:
    print(f"\nSCORE={sc}\nMETHOD={method}\nPLAINTEXT={pt}\n")
