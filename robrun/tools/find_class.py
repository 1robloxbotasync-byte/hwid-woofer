import re, io, sys
path = r"C:\Users\Cheet\Desktop\robruncheat\dump\dump.cs"
kw = sys.argv[1] if len(sys.argv) > 1 else "Character"
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 5

lines = io.open(path, "r", encoding="utf-8", errors="ignore").read().splitlines()
starts = []
for i, ln in enumerate(lines):
    if re.match(r"^(public |internal |private |protected )(sealed |abstract |partial |static )*(class|struct) ", ln) and kw.lower() in ln.lower():
        starts.append(i)

print("matches:", len(starts))
for s in starts[:limit]:
    end = s
    while end < len(lines) and lines[end].strip() != "}":
        end += 1
    print("\n".join(lines[s:end+1]))
    print("-" * 70)
