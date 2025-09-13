# I'll try various classical transformations (Caesar/ROT, ROT13, ROT47, Atbash, Vigenère with some guessed keys)
cipher = "vzyyrpf1zazz0piphoedxpvt2fu9i518$9_9f_php_vr"

from itertools import cycle
import string
def caesar(s, shift):
    res = []
    for ch in s:
        if 'a' <= ch <= 'z':
            res.append(chr((ord(ch)-97+shift)%26 + 97))
        elif 'A' <= ch <= 'Z':
            res.append(chr((ord(ch)-65+shift)%26 + 65))
        else:
            res.append(ch)
    return ''.join(res)

def atbash(s):
    res = []
    for ch in s:
        if 'a' <= ch <= 'z':
            res.append(chr(122 - (ord(ch)-97)))
        elif 'A' <= ch <= 'Z':
            res.append(chr(90 - (ord(ch)-65)))
        else:
            res.append(ch)
    return ''.join(res)

def rot47(s):
    res = []
    for ch in s:
        o = ord(ch)
        if 33 <= o <= 126:
            res.append(chr(33 + ((o - 33 + 47) % 94)))
        else:
            res.append(ch)
    return ''.join(res)

def vigenere_decrypt(cipher, key):
    res = []
    ki = 0
    for ch in cipher:
        if ch.isalpha():
            k = key[ki % len(key)].lower()
            shift = ord(k) - 97
            # decrypt: shift back
            if ch.islower():
                res.append(chr((ord(ch)-97 - shift) % 26 + 97))
            else:
                res.append(chr((ord(ch)-65 - shift) % 26 + 65))
            ki += 1
        else:
            res.append(ch)
    return ''.join(res)

# Try Caesar shifts
caesar_results = [(shift, caesar(cipher, shift)) for shift in range(26)]

# Try Atbash and ROT47
atbash_result = atbash(cipher)
rot47_result = rot47(cipher)

# Try Vigenere with some guessed keys
keys = ["burris","rotating","transformations","php","secret","password","key","flag","watctf","burrisnotes","notes","vigenere","alphabet"]
vig_results = [(k, vigenere_decrypt(cipher,k)) for k in keys]

# Show results
print("=== Caesar shifts ===")
for shift, res in caesar_results:
    print(shift, res)
print("\n=== Atbash ===")
print(atbash_result)
print("\n=== ROT47 ===")
print(rot47_result)
print("\n=== Vigenere guesses ===")
for k,res in vig_results:
    print(k, res)
