import json

from mobile_bui.corpus import validate_corpus

result = validate_corpus()
print(json.dumps(result, indent=2))
raise SystemExit(0 if result["valid"] else 1)
