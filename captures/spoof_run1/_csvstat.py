import csv, collections, sys
for f in ["captures/spoof_run1/injB.csv","captures/spoof_run1/injB2.csv"]:
    rows=list(csv.DictReader(open(f, newline="", encoding="utf-8-sig")))
    kinds=collections.Counter(r.get("Kind","") for r in rows)
    tags=collections.Counter(r.get("Tag","") for r in rows)
    dsts=collections.Counter(r.get("Dst","") for r in rows)
    print(f, "rows=",len(rows))
    print("  kinds:", dict(kinds))
    print("  tags:", dict(tags))
    print("  first:", rows[0] if rows else None)
    print("  last:", rows[-1] if rows else None)
