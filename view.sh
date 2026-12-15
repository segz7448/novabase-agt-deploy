#!/bin/sh
# nb-view: open the NovaBase dashboard in AGT Browser on this agent's
# own XFCE desktop. Waits for the xfce session slot, the X display
# socket, and NovaBase answering on loopback, then launches the
# browser headed on that display. Part of the NovaBase AGT
# compatibility test; NovaBase itself stays bound to 127.0.0.1.
PY=/data/data/com.novainc.agt/files/usr/bin/python3

DISP=$("$PY" - <<'EOF'
import json, os, sys, time, urllib.request

alloc = "/data/data/com.novainc.agt/files/addons/xfce/state/alloc.json"
disp = None
for _ in range(900):
    try:
        d = json.load(open(alloc))
        if "instinct" in d:
            disp = 90 + d["instinct"]
            break
    except Exception:
        pass
    time.sleep(1)
if disp is None:
    raise SystemExit("nb-view: no xfce slot allocated for instinct")

sock = "/data/data/com.novainc.agt/files/addons/xfce/var/.X11-unix/X%d" % disp
for _ in range(900):
    if os.path.exists(sock):
        break
    time.sleep(1)
else:
    raise SystemExit("nb-view: display socket never appeared")

for _ in range(900):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8090/api/health", timeout=2) as r:
            if r.status == 200:
                print(disp)
                sys.exit(0)
    except Exception:
        pass
    time.sleep(1)
raise SystemExit("nb-view: novabase never answered on 127.0.0.1:8090")
EOF
) || exit 1

exec env DISPLAY=":$DISP" agt-browser "http://127.0.0.1:8090/_/"
