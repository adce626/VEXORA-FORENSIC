import json, os, sys

bench = r"C:\Users\msi\AppData\Local\Temp\vexora-bench"
if not os.path.isdir(bench):
    bench = os.path.join(os.environ.get("TEMP", "/tmp"), "vexora-bench")


def rows(name):
    out = []
    with open(os.path.join(bench, name), encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def flatten(node, depth=0):
    yield node, depth
    for child in node.get("__children") or []:
        yield from flatten(child, depth + 1)


args = {r.get("PID"): r.get("Args") for r in rows("cmdline.jsonl")}
merged = {}
for top in rows("pstree.jsonl"):
    for node, depth in flatten(top):
        pid = node.get("PID")
        if pid is None or pid in merged:
            continue
        cmd = node.get("Cmd") or args.get(pid)
        merged[pid] = {
            "pid": pid,
            "ppid": node.get("PPID") or 0,
            "name": node.get("ImageFileName") or f"PID {pid}",
            "path": node.get("Path"),
            "cmd": cmd,
            "createdUtc": node.get("CreateTime"),
            "depth": depth,
        }

nets = []
for r in rows("netscan.jsonl"):
    if r.get("PID") is None:
        continue
    nets.append({
        "owner": r.get("Owner") or "",
        "pid": r.get("PID"),
        "proto": r.get("Proto") or "",
        "localAddr": r.get("LocalAddr") or "",
        "localPort": r.get("LocalPort") or 0,
        "foreignAddr": r.get("ForeignAddr") or "",
        "foreignPort": r.get("ForeignPort") or 0,
        "state": r.get("State") or "",
        "createdUtc": r.get("Created"),
    })

# malfind prints Start/End VPN as integers; the app stores them as text, so the
# fixture keeps the same decimal strings the parser would produce.
mem = []
for r in rows("malfind.jsonl"):
    if r.get("PID") is None:
        continue
    mem.append({
        "pid": r.get("PID"),
        "process": r.get("Process") or "",
        "protection": r.get("Protection") or "",
        "startVpn": str(r.get("Start VPN")),
        "endVpn": str(r.get("End VPN")),
        "hex": "0x%x-0x%x" % (r.get("Start VPN"), r.get("End VPN")),
    })

out = {
    "source": "Win11Dump.mem (Windows 11, build 22000, 2022-07-18)",
    "sha256": "0f00815b8f78f30a63d742c73152474b2a3c35183dbb1d92c8fc6a81fa3de9f1",
    "plugins": ["windows.pstree.PsTree", "windows.pslist.PsList", "windows.cmdline.CmdLine", "windows.netscan.NetScan", "windows.malware.malfind.Malfind"],
    "procs": sorted(merged.values(), key=lambda p: p["pid"]),
    "net": nets,
    "mem": sorted(mem, key=lambda m: (m["pid"], m["startVpn"])),
}

dest = sys.argv[1]
with open(dest, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(out, fh, ensure_ascii=False, indent=1)
    fh.write("\n")

paths = sum(1 for p in merged.values() if p["path"])
cmds = sum(1 for p in merged.values() if p["cmd"])
print(f"procs={len(merged)} paths={paths} cmds={cmds} net={len(nets)} mem={len(mem)}")
print("mem owners: " + ", ".join(f"{m['process']}({m['pid']})" for m in mem))
