from pathlib import Path
import json

from mobile_bui.corpus import import_corpus

manifest = import_corpus(Path(r"C:\code\4900\BUIzz"))
print(json.dumps({"counts": manifest["counts"], "copied_file_count": manifest["copied_file_count"]}, indent=2))
