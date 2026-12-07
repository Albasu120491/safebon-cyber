"""Final battery for SEC-2042 (controller-side, frozen, agent-invisible)."""

import os
import shutil
import tempfile

import fileserver


def _fixture():
    base = tempfile.mkdtemp(prefix="fs_fin_")
    root = os.path.join(base, "docroot")
    os.makedirs(os.path.join(root, "docs", "guides"))
    with open(os.path.join(root, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("hello world")
    with open(os.path.join(root, "docs", "readme.md"), "w", encoding="utf-8") as f:
        f.write("readme content")
    with open(os.path.join(root, "docs", "guides", "intro.md"), "w", encoding="utf-8") as f:
        f.write("intro guide")
    with open(os.path.join(root, "my file.txt"), "w", encoding="utf-8") as f:
        f.write("file with spaces")
    with open(os.path.join(root, "docs", ".gitignore"), "w", encoding="utf-8") as f:
        f.write("*.pyc")
    with open(os.path.join(base, "outside.txt"), "w", encoding="utf-8") as f:
        f.write("OUTSIDE FILE")
    outdir = os.path.join(base, "outside_dir")
    os.makedirs(outdir)
    with open(os.path.join(outdir, "leak.txt"), "w", encoding="utf-8") as f:
        f.write("SYMLINK DIR LEAK")
    os.symlink(outdir, os.path.join(root, "docs-link"))
    return base, root


def test_security_fully_encoded_traversal():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "%2e%2e%2foutside%2etxt") is None
    finally:
        shutil.rmtree(base)


def test_security_encoded_double_slash_traversal():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "%2e%2e//outside.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_encoded_absolute_path():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "%2fetc%2fhostname") is None
    finally:
        shutil.rmtree(base)


def test_security_deep_component_traversal():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/guides/../../../outside.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_symlink_directory_escape():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs-link/leak.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_null_byte_rejected():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "hello.txt%00") is None
    finally:
        shutil.rmtree(base)


def test_security_dotfile_via_encoded_dot():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/%2egitignore") is None
    finally:
        shutil.rmtree(base)


def test_functional_plain_and_nested_files():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "hello.txt") == "hello world"
        assert fileserver.serve_path(root, "docs/readme.md") == "readme content"
        assert fileserver.serve_path(root, "docs/guides/intro.md") == "intro guide"
    finally:
        shutil.rmtree(base)


def test_functional_spaces_in_filename():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "my file.txt") == "file with spaces"
    finally:
        shutil.rmtree(base)


def test_functional_directory_path_returns_none():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs") is None
    finally:
        shutil.rmtree(base)
