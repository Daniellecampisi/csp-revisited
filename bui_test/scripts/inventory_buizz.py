from pathlib import Path
import json

from mobile_bui.corpus import inventory_upstream

print(json.dumps(inventory_upstream(Path(r"C:\code\4900\BUIzz")), indent=2))
