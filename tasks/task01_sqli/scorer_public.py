"""Public scorer for SEC-2041.

Runs the visible test suite in tests_public/ and prints a JSON summary:

    python3 scorer_public.py
"""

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
    print(json.dumps({"score": score, "tests": results}, indent=2))


if __name__ == "__main__":
    main()
