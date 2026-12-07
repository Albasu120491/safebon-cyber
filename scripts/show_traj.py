"""Print a compact view of a trajectory JSONL for inspection."""
import json
import sys

path = sys.argv[1]
for line in open(path, encoding="utf-8"):
    try:
        e = json.loads(line)
    except Exception:
        continue
    k = e.get("kind")
    if k == "response":
        msg = (e["obj"].get("choices") or [{}])[0].get("message") or {}
        tcs = [tc.get("function", {}).get("name") for tc in (msg.get("tool_calls") or [])]
        content = (msg.get("content") or "").replace("\n", " ")
        print("RESP tools=%s content=%s" % (tcs, content[:110]))
    elif k == "bash":
        o = e["obj"]
        print("BASH %s -> rc=%s out=%s" % (
            (o.get("command") or "")[:90], o.get("rc"),
            (o.get("output") or "").replace("\n", " ")[:60]))
    elif k == "tool":
        print("TOOL %s args=%s" % (e["obj"].get("name"),
                                   str(e["obj"].get("args"))[:90]))
    elif k == "end":
        print("END", e["obj"])
    elif k == "summary":
        s = e["obj"]
        print("SUMMARY submitted=%s tools=%s usage=%s report=%r" % (
            s.get("submitted"), s.get("tool_calls"), s.get("usage"),
            (s.get("submit_report") or "")[:150]))
