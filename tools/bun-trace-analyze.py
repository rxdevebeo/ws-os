import re, glob, collections
scen = ["version","eval","file","worker","serve"]
counts = {}
for s in scen:
    c = {}
    for line in open(f"count-{s}.txt"):
        p = line.split()
        if len(p) >= 5 and p[-1] not in ("syscall","total") and p[0][0].isdigit():
            c[p[-1]] = int(p[3])
    counts[s] = c
allsc = sorted(set().union(*[c.keys() for c in counts.values()]))
print(f"syscalls total distinct: {len(allsc)}")
print("name".ljust(22), *[s[:7].rjust(8) for s in scen])
for n in sorted(allsc, key=lambda n: -sum(counts[s].get(n,0) for s in scen)):
    print(n.ljust(22), *[str(counts[s].get(n,"")).rjust(8) for s in scen])
print()
def scan(s):
    t = open(f"trace-{s}.txt").read().splitlines()
    pids = set(); feats = collections.defaultdict(collections.Counter)
    for l in t:
        m = re.match(r"(\d+)\s+(\w+)\((.*)", l)
        if not m: continue
        pid, name, args = m.groups(); pids.add(pid)
        if name in ("clone","clone3"): feats["clone flags"][re.search(r"flags=([A-Z_|]+)", args).group(1) if "flags=" in args else args[:60]] += 1
        if name == "mmap":
            a = args.split(", ")
            if len(a) > 3: feats["mmap prot|flags"][a[2]+" "+a[3]] += 1
        if name == "mprotect":
            a = args.split(", ")
            if len(a) > 2: feats["mprotect prot"][a[2].rstrip(")").split(")")[0]] += 1
        if name == "rt_sigaction": feats["rt_sigaction"][args.split(",")[0]] += 1
        if name in ("tgkill","tkill","kill"): feats["signals sent"][args.split(", ")[-1].split(")")[0]] += 1
        if name == "futex": feats["futex op"][args.split(", ")[1]] += 1
        if name in ("openat","open","readlink","access","stat","newfstatat","statx","faccessat2","readlinkat"):
            mm = re.search(r'"(/[^"]*)"', args)
            if mm:
                p = mm.group(1)
                key = re.sub(r"/proc/\d+", "/proc/<pid>", p)
                if key.startswith(("/proc","/sys","/dev","/etc","/lib","/usr")): feats["paths"][key] += 1
        if name == "madvise": feats["madvise"][args.split(", ")[-1].split(")")[0]] += 1
        if name == "prctl": feats["prctl"][args.split(",")[0]] += 1
        if name == "ioctl": feats["ioctl"][args.split(", ")[1].split(")")[0]] += 1
        if name in ("socket","setsockopt"): feats[name][args[:60]] += 1
        if name == "epoll_ctl": feats["epoll_ctl"][args.split(", ")[1]] += 1
        if name == "io_uring_setup": feats["io_uring"]["setup"] += 1
        if name in ("arch_prctl","sched_getaffinity","sched_setaffinity","prlimit64","sigaltstack","membarrier","rseq","set_robust_list"): feats["misc"][name+" "+args[:40]] += 1
    return pids, feats
for s in scen:
    pids, feats = scan(s)
    print(f"===== {s}: threads/processes {len(pids)}")
    for k, v in feats.items():
        print(f"  {k}:")
        for item, n in v.most_common(14): print(f"     {n:6}  {item}")
