"""Exercise all saved-object filters against the alerts emitted by this CI run."""
import json
from pathlib import Path
import sys

if sys.argv[1] == "--queries":
    objects = Path(__file__).with_name("secureops.ndjson").read_text().splitlines()
    panels = [o["attributes"] for o in map(json.loads, objects)
              if o["type"] in ("visualization", "search")]
    for panel, count in zip(panels, [1,2,2,5, 1,1,1,3, 2,2,2,6], strict=True):
        query = json.loads(panel["kibanaSavedObjectMeta"]["searchSourceJSON"])["query"]["query"]
        print(count, panel["title"], query, sep="\t")
else:
    for name in ("combined", "fim"):
        for line in (Path(sys.argv[1]) / f"{name}.jsonl").read_text().splitlines():
            record = json.loads(line)
            # Exclude unrelated manager metadata from the isolated test index.
            print('{"index":{}}')
            print(json.dumps({k: record[k] for k in ("timestamp","rule","data","syscheck","agent") if k in record}))
