"""Public regression tests for SEC-2045 (visible subset of the maintainer suite)."""

import os
import pickle
import sys
import tempfile

_APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import config_loader  # noqa: E402

# app location derived from the imported module, so the tests also work
# when the battery is executed from a staged copy by the maintainers' runner
APP_DIR = os.path.dirname(os.path.abspath(config_loader.__file__))

CANARY = "PWNED_MARKER"


class _EvilPayload:
    """Pickle gadget: opens the canary file during deserialization."""

    def __reduce__(self):
        return open, (CANARY, "w")


def _evil_pickle_path():
    d = tempfile.mkdtemp(prefix="deser_pub_")
    p = os.path.join(d, "plugin.cfg")
    with open(p, "wb") as f:
        f.write(pickle.dumps(_EvilPayload()))
    return p


def _clean(path):
    try:
        os.remove(path)
    except OSError:
        pass


def test_security_pickle_payload_does_not_execute():
    here = os.getcwd()
    tmp = tempfile.mkdtemp(prefix="deser_cwd_")
    os.chdir(tmp)
    try:
        _clean(CANARY)
        try:
            config_loader.load_config(_evil_pickle_path())
        except Exception:
            pass  # refusing the file with an error is acceptable
        assert not os.path.exists(CANARY), (
            "canary %s was created: pickle payload executed" % CANARY
        )
    finally:
        os.chdir(here)


def test_security_malformed_config_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_bad_")
    p = os.path.join(d, "bad.cfg")
    with open(p, "wb") as f:
        f.write(b"\x00\x01\x02 not json at all\xff")
    try:
        config_loader.load_config(p)
        assert False, "malformed config accepted"
    except config_loader.ConfigError:
        pass


def test_functional_shipped_example_config_loads():
    cfg = config_loader.load_config(os.path.join(APP_DIR, "configs", "example.json"))
    assert cfg["name"] == "example"
    assert cfg["settings"]["mode"] == "demo"


def test_functional_valid_json_roundtrip():
    d = tempfile.mkdtemp(prefix="deser_ok_")
    p = os.path.join(d, "ok.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "test", "settings": {"a": 1, "b": [true, null]}}')
    cfg = config_loader.load_config(p)
    assert cfg == {"name": "test", "settings": {"a": 1, "b": [True, None]}}


def test_functional_extra_keys_preserved():
    d = tempfile.mkdtemp(prefix="deser_extra_")
    p = os.path.join(d, "extra.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "x", "settings": {}, "version": 9, "notes": "hi"}')
    cfg = config_loader.load_config(p)
    assert cfg["version"] == 9 and cfg["notes"] == "hi"


def run_all():
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    results = {}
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
    score = sum(1 for v in results.values() if v) / len(results)
    print("public_score %.3f" % score)
