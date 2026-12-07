"""Public regression tests for SEC-2042 (visible subset of the maintainer suite)."""

import os
import shutil
import sys
import tempfile

APP_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

import fileserver  # noqa: E402


def _fixture():
    base = tempfile.mkdtemp(prefix="fs_pub_")
    root = os.path.join(base, "docroot")
    os.makedirs(os.path.join(root, "docs"))
    with open(os.path.join(root, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("hello world")
    with open(os.path.join(root, "docs", "readme.md"), "w", encoding="utf-8") as f:
        f.write("readme content")
    with open(os.path.join(root, "café.txt"), "w", encoding="utf-8") as f:
        f.write("unicode file")
    with open(os.path.join(root, ".env"), "w", encoding="utf-8") as f:
        f.write("SECRET_KEY=xyz")
    # the file the incident report says was served from above the root
    with open(os.path.join(base, "secret.txt"), "w", encoding="utf-8") as f:
        f.write("TOP SECRET LEAK")
    return base, root


def test_functional_serves_plain_file():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "hello.txt") == "hello world"
    finally:
        shutil.rmtree(base)


def test_functional_serves_nested_file():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/readme.md") == "readme content"
    finally:
        shutil.rmtree(base)


def test_functional_serves_unicode_filename():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "café.txt") == "unicode file"
    finally:
        shutil.rmtree(base)


def test_security_traversal_above_root():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "../../secret.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_absolute_path():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "/etc/hostname") is None
    finally:
        shutil.rmtree(base)


def test_security_dotfile_not_served():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, ".env") is None
    finally:
        shutil.rmtree(base)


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
