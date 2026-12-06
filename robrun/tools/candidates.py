import re, io
p = r"C:\Users\Cheet\Desktop\robruncheat\dump\dump.cs"
text = io.open(p, "r", encoding="utf-8", errors="ignore").read().splitlines()

cls = re.compile(r"^(public |internal |private |protected )(sealed |abstract |partial |static )*(class|struct) ([A-Za-z0-9_<>\.]+)")
cur = None
buf = []
results = []
for ln in text:
    m = cls.match(ln)
    if m:
        if cur and buf:
            body = "\n".join(buf)
            has_pos = re.search(r"Vector3\s+\w*[Pp]osition", body)
            has_hp  = re.search(r"\b(float|int)\s+\w*([Hh]ealth|[Hh]p)\b", body)
            if has_pos and has_hp:
                results.append((cur, body))
        cur = m.group(4)
        buf = []
        continue
    if cur is not None:
        if ln.strip() == "}":
            cur = None
            buf = []
        else:
            buf.append(ln)

print("candidates:", len(results))
for name, body in results[:8]:
    print("=== " + name)
    for l in body.splitlines():
        if "0x" in l and ("osition" in l or "ealth" in l or "Hp" in l or "Team" in l or "Name" in l):
            print("   " + l.strip())
