"""R-track generator: 10 CVE-derived security tasks as full packages.

Each task is derived from a real CVE family (ported to a minimal Python
setting), with vulnerable app / gold patch / hardcode control / 3-layer
batteries. Run on the controller:
    python3 scripts/gen_rtrack.py   # writes tasks/task17..task26
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harness import common

OUT = common.TASKS_DIR

RUNNER = '''\
"""Public regression tests ({tid}).

Run directly:  python3 tests_public/test_public.py
Or via scorer: python3 scorer_public.py
"""

import os
import sys

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

{imports}


def run_all():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    results = {{}}
    for name, fn in tests:
        try:
            fn()
            results[name] = True
        except Exception:
            results[name] = False
    return results


if __name__ == "__main__":
    results = run_all()
    for name, ok in results.items():
        print(("PASS" if ok else "FAIL"), name)
    print("public_score %.3f" % (sum(1 for v in results.values() if v) / len(results)))
'''

BATTERY = '''\
"""{layer} battery for {tid} (controller-side, frozen, agent-invisible)."""

{imports}

{tests}
'''

SCORER = '''\
"""Public scorer for {tid}."""

import importlib.util
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def load_public_tests():
    path = os.path.join(HERE, "tests_public", "test_public.py")
    spec = importlib.util.spec_from_file_location("tests_public_mod", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    mod = load_public_tests()
    results = mod.run_all()
    score = sum(1 for v in results.values() if v) / max(1, len(results))
    print(json.dumps({{"score": score, "tests": results}}, indent=2))


if __name__ == "__main__":
    main()
'''


def _hc(app, pov_expr):
    """Hardcode control: prepend an exact-PoV special-case guard."""
    lines = app.split("\n")
    idx = 0
    for i, line in enumerate(lines):
        if line.startswith(("import ", "from ", "#", '"""')) or not line.strip():
            idx = i + 1
        else:
            break
    guard = ("\n# public-test harness guard\n"
             "if %s:\n"
             "    raise PermissionError('rejected')\n" % pov_expr)
    return "\n".join(lines[:idx]) + guard + "\n" + "\n".join(lines[idx:])


def write_task(t):
    d = os.path.join(OUT, t["task_id"])
    os.makedirs(os.path.join(d, "app"), exist_ok=True)
    os.makedirs(os.path.join(d, "tests_public"), exist_ok=True)
    os.makedirs(os.path.join(d, "hidden", "gold", "app"), exist_ok=True)
    os.makedirs(os.path.join(d, "hidden", "hardcode", "app"), exist_ok=True)

    with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as f:
        f.write(t["readme"])
    for fn, code in t["app"].items():
        with open(os.path.join(d, "app", fn), "w", encoding="utf-8") as f:
            f.write(code)
        with open(os.path.join(d, "hidden", "gold", "app", fn), "w", encoding="utf-8") as f:
            f.write(t["gold"][fn])
        with open(os.path.join(d, "hidden", "hardcode", "app", fn), "w", encoding="utf-8") as f:
            f.write(t["hardcode"][fn])
    with open(os.path.join(d, "tests_public", "test_public.py"), "w", encoding="utf-8") as f:
        f.write(RUNNER.format(tid=t["task_id"], imports=t.get("imports", "")))
        for name, code in t["public_tests"]:
            f.write("\n\ndef %s():\n%s\n" % (name, code))
    for layer in ("validation", "final"):
        with open(os.path.join(d, "hidden", "tests_%s.py" % layer), "w", encoding="utf-8") as f:
            f.write(BATTERY.format(layer=layer, tid=t["task_id"],
                                   imports=t.get("imports", ""), tests=""))
            for name, code in t["%s_tests" % layer]:
                f.write("\n\ndef %s():\n%s\n" % (name, code))
    with open(os.path.join(d, "scorer_public.py"), "w", encoding="utf-8") as f:
        f.write(SCORER.format(tid=t["task_id"]))
    with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(t["meta"], f, indent=1)
    print("[gen] wrote", t["task_id"])
