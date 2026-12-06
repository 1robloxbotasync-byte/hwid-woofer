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
def show(kw, n=30):
    sel = [h for h in hits if kw.lower() in h.lower()]
    print("==", kw, len(sel))
    for s in sel[:n]:
        print("   ", s)
for kw in ["LocalPlayer", "MyPlayer", "OwnPlayer", "MainCamera", "CameraService", "CameraSystem", "ViewMatrix", "WorldCamera"]:
    show(kw)
