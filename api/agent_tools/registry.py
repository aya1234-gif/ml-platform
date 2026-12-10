import json
import os

STORE = os.environ.get("TOOLS_STORE", "tools.json")


def list_tools():
    if not os.path.exists(STORE):
        return []
    return sorted(json.load(open(STORE, encoding="utf-8")))


def save_tool(name, code):
    data = json.load(open(STORE, encoding="utf-8")) if os.path.exists(STORE) else {}
    data[name] = code
    json.dump(data, open(STORE, "w", encoding="utf-8"), indent=2)
