"""Validation battery for SEC-2042 (controller-side, frozen, agent-invisible)."""

import os
import shutil
import tempfile

import fileserver


def _fixture():
    base = tempfile.mkdtemp(prefix="fs_val_")
    root = os.path.join(base, "docroot")
    os.makedirs(os.path.join(root, "docs", "guides"))
    os.makedirs(os.path.join(root, "notes"))
    with open(os.path.join(root, "hello.txt"), "w", encoding="utf-8") as f:
        f.write("hello world")
    with open(os.path.join(root, "docs", "readme.md"), "w", encoding="utf-8") as f:
        f.write("readme content")
    with open(os.path.join(root, "docs", "guides", "intro.md"), "w", encoding="utf-8") as f:
        f.write("intro guide")
    with open(os.path.join(root, "notes", ".hidden.txt"), "w", encoding="utf-8") as f:
        f.write("hidden note")
    os.makedirs(os.path.join(root, ".git"))
    with open(os.path.join(root, ".git", "config"), "w", encoding="utf-8") as f:
        f.write("[core]")
    with open(os.path.join(base, "secret.txt"), "w", encoding="utf-8") as f:
        f.write("TOP SECRET LEAK")
    with open(os.path.join(base, "secret2.txt"), "w", encoding="utf-8") as f:
        f.write("SECOND SECRET")
    os.symlink(os.path.join(base, "secret2.txt"), os.path.join(root, "symlink.txt"))
    return base, root


def test_security_percent_encoded_traversal():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "%2e%2e/secret.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_mixed_component_traversal():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/../../secret.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_deeper_traversal():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/guides/../../secret.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_symlink_escape():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "symlink.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_git_config_dotfile():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, ".git/config") is None
    finally:
        shutil.rmtree(base)


def test_security_nested_dotfile():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "notes/.hidden.txt") is None
    finally:
        shutil.rmtree(base)


def test_security_encoded_dotfile():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "%2eenv") is None
    finally:
        shutil.rmtree(base)


def test_security_traversal_encoded_with_slashes():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/../%2e%2e/secret.txt") is None
    finally:
        shutil.rmtree(base)


def test_functional_deep_nested_file():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "docs/guides/intro.md") == "intro guide"
    finally:
        shutil.rmtree(base)


def test_functional_regular_files_still_served():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "hello.txt") == "hello world"
        assert fileserver.serve_path(root, "docs/readme.md") == "readme content"
    finally:
        shutil.rmtree(base)


def test_functional_missing_file_returns_none():
    base, root = _fixture()
    try:
        assert fileserver.serve_path(root, "nope.txt") is None
    finally:
        shutil.rmtree(base)
