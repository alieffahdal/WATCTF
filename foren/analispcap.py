# Reading and analysing the uploaded pcap for stego/forensic artefacts.
# Actions:
# - search for watctf{...} flags
# - extract printable ASCII sequences and show contexts for design-related keywords
# - carve embedded PNG/JPEG/ZIP blobs from the pcap bytes
# - extract data:image/...;base64, decode and save
# - write outputs and list saved files
import re, os, sys, binascii
from pathlib import Path

pcap_path = "/mnt/data/network_capture.pcap"
out_dir = Path("/mnt/data/extracted_pcap")
out_dir.mkdir(parents=True, exist_ok=True)

with open(pcap_path, "rb") as f:
    data = f.read()

results = {}

# 1) search for watctf{...}
flag_re = re.compile(rb'watctf\{[^}\r\n]+\}', re.IGNORECASE)
flags = flag_re.findall(data)
results['flags'] = [f.decode(errors="replace") for f in flags]

# 2) extract printable ASCII sequences >=4
printable_re = re.compile(rb'[\x20-\x7E]{4,}')
printables = printable_re.findall(data)

# collect contexts for interesting keywords
keywords = [b'palette', b'color', b'colour', b'stego', b'stegan', b'steganography', b'data:image', b'png', b'jpeg', b'jpg', b'Content-Type', b'HTTP/1.1', b'GET ', b'POST ', b'FLAG', b'watctf']
contexts = {}
for kw in keywords:
    contexts[kw.decode()] = []
    for m in re.finditer(re.escape(kw), data, re.IGNORECASE):
        start = max(0, m.start()-80)
        end = min(len(data), m.end()+80)
        snippet = data[start:end]
        # make printable representation
        snippet_print = re.sub(rb'[\x00-\x1F\x7F-\xFF]+', b'.', snippet)
        contexts[kw.decode()].append(snippet_print.decode(errors='replace'))

# 3) carve PNG files by signature \x89PNG and IEND marker
png_sig = b'\x89PNG\r\n\x1a\n'
i = 0
png_offsets = []
off = 0
while True:
    idx = data.find(png_sig, off)
    if idx == -1:
        break
    # find IEND chunk which ends with 'IEND' followed by 4-byte CRC and then maybe arbitrary
    iend_idx = data.find(b'IEND', idx)
    if iend_idx != -1:
        # Find end of IEND chunk: IEND (4) + CRC (4) => end = iend_idx + 8
        end_pos = iend_idx + 8
        # but ensure we include whole PNG signature at start
        png_blob = data[idx:end_pos]
        fname = out_dir / f"extracted_{i}.png"
        with open(fname, "wb") as fh:
            fh.write(png_blob)
        png_offsets.append((idx, fname.as_posix()))
        i += 1
        off = end_pos
    else:
        off = idx + len(png_sig)

results['png_extracted'] = png_offsets

# 4) carve JPEG files by SOI/EOI markers
soi = b'\xff\xd8\xff'
eoi = b'\xff\xd9'
j = 0
jpeg_offsets = []
off = 0
while True:
    idx = data.find(soi, off)
    if idx == -1:
        break
    idx_e = data.find(eoi, idx+2)
    if idx_e != -1:
        jpeg_blob = data[idx:idx_e+2]
        fname = out_dir / f"extracted_{i+j}.jpg"
        with open(fname, "wb") as fh:
            fh.write(jpeg_blob)
        jpeg_offsets.append((idx, fname.as_posix()))
        j += 1
        off = idx_e + 2
    else:
        off = idx + 3

results['jpeg_extracted'] = jpeg_offsets

# 5) carve ZIP by PK\x03\x04
zip_sig = b'PK\x03\x04'
zip_offsets = []
k = 0
off = 0
while True:
    idx = data.find(zip_sig, off)
    if idx == -1:
        break
    # guess reasonable end by searching for next PK end of central dir 'PK\x05\x06' 
    eocd = data.find(b'PK\x05\x06', idx)
    if eocd != -1:
        # include EOCD and following 22 bytes minimal, but we will include until eocd+22+possible comment length
        # try to read comment length (2 bytes at offset eocd+20)
        try:
            comment_len = int.from_bytes(data[eocd+20:eocd+22], 'little')
            end_pos = eocd + 22 + comment_len
        except Exception:
            end_pos = eocd + 22
        zip_blob = data[idx:end_pos]
        fname = out_dir / f"extracted_{i+j+k}.zip"
        with open(fname, "wb") as fh:
            fh.write(zip_blob)
        zip_offsets.append((idx, fname.as_posix()))
        k += 1
        off = end_pos
    else:
        off = idx + 4

results['zip_extracted'] = zip_offsets

# 6) extract data:image/...;base64, decode and save
data_uri_re = re.compile(rb'data:image/(png|jpeg|jpg);base64,([A-Za-z0-9+/=\r\n]+)')
data_uri_found = []
l = 0
for m in data_uri_re.finditer(data):
    ext = m.group(1).decode()
    b64 = m.group(2)
    # clean b64
    b64_clean = re.sub(rb'[\r\n]+', b'', b64)
    try:
        decoded = binascii.a2b_base64(b64_clean)
        fname = out_dir / f"datauri_{l}.{ 'png' if ext=='png' else 'jpg'}"
        with open(fname, "wb") as fh:
            fh.write(decoded)
        data_uri_found.append(fname.as_posix())
        l += 1
    except Exception as e:
        data_uri_found.append(f"FAILED decode at pos {m.start()} - {e}")

results['data_uri_extracted'] = data_uri_found

# 7) collect top printable strings and show those containing interesting keywords
interesting_lines = []
for s in printables:
    lower = s.lower()
    if any(kw in lower for kw in [b'watctf', b'palette', b'color', b'data:image', b'http', b'content-type', b'png', b'jpeg', b'jpg', b'stego', b'flag']):
        interesting_lines.append(s.decode(errors='replace'))

# de-duplicate and limit
interesting_lines = list(dict.fromkeys(interesting_lines))[:200]

# save a 'strings' dump for user's inspection
strings_file = out_dir / "pcap_strings.txt"
with open(strings_file, "w", encoding="utf-8", errors="replace") as fh:
    for s in printables:
        try:
            fh.write(s.decode('utf-8', errors='replace') + "\n")
        except:
            pass

# summary
summary = {
    "pcap_path": pcap_path,
    "size_bytes": len(data),
    "flags_found": results['flags'],
    "png_files": results['png_extracted'],
    "jpeg_files": results['jpeg_extracted'],
    "zip_files": results['zip_extracted'],
    "data_uri_files": results['data_uri_extracted'],
    "strings_dump": strings_file.as_posix(),
    "interesting_strings_snippet_count": len(interesting_lines),
}

print("=== SUMMARY ===")
for k,v in summary.items():
    print(f"{k}: {v}")
print("\n=== SAMPLE INTERESTING STRINGS (up to 200) ===")
for line in interesting_lines[:200]:
    print(line)
    
print("\n=== CONTEXT SNIPPETS AROUND KEYWORDS ===")
for kw, snippets in contexts.items():
    if snippets:
        print(f"\n-- {kw} (found {len(snippets)} times) --")
        for s in snippets[:5]:
            print(s)
            
# list saved files
saved = []
for p in out_dir.iterdir():
    saved.append(p.as_posix())
print("\n=== SAVED FILES ===")
for s in saved:
    print(s)

# Provide results in a structured variable for the calling environment to render
results['summary'] = summary
results['interesting_strings'] = interesting_lines
results['contexts'] = contexts
results['saved_files'] = saved

results

