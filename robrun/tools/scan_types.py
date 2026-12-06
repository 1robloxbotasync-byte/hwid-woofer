import re, io
p = r"C:\Users\Cheet\Desktop\robruncheat\dump\dump.cs"
pat = re.compile(r"^(?:public |internal |private |protected |static |sealed |abstract |partial |readonly )*(class|struct|enum|interface)\s+([A-Za-z0-9_<>\.]+)")
hits = []
with io.open(p, "r", encoding="utf-8", errors="ignore") as f:
    for line in f:
        if line.startswith(("public ", "internal ", "private ", "protected ")):
            m = pat.match(line)
            if m:
                hits.append(m.group(2))
print("total types:", len(hits))
for k in ["Player", "Character", "Entity", "Unit", "Pawn", "Actor", "Ped", "Human", "Bot"]:
    sel = [h for h in hits if k.lower() in h.lower()]
    print(k, len(sel), sel[:20])
