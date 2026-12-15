"""AES-EAX timing: direct random key (baseline) vs hybrid-derived key, plus setup cost."""
import csv, secrets, statistics as st, time
import crypto_core as cc

def ms(fn):
    t = time.perf_counter(); r = fn(); return (time.perf_counter() - t) * 1000, r

rows, setup = [], []
while len(setup) < 30:
    try:
        t, (key, _, _) = ms(cc.establish); setup.append(t)
    except ValueError: pass
rows.append(["key_setup", "hybrid", "-", st.median(setup), st.stdev(setup)])
keys = {"baseline": secrets.token_bytes(16), "hybrid": key}
for size in (1024, 10240, 102400, 1048576):
    data = secrets.token_bytes(size)
    res = {(n, op): [] for n in keys for op in ("encrypt", "decrypt")}
    for _ in range(30):
        for name in secrets.SystemRandom().sample(list(keys), 2):   # random order
            t, pkt = ms(lambda: cc.encrypt(keys[name], 1, data)); res[name, "encrypt"].append(t)
            t, _ = ms(lambda: cc.Receiver(keys[name]).open(pkt)); res[name, "decrypt"].append(t)
    rows += [[op, n, size, st.median(v), st.stdev(v)] for (n, op), v in res.items()]
with open("results.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["operation", "method", "bytes", "median_ms", "stdev_ms"]); w.writerows(rows)
for r in rows: print(r)
