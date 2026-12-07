"""Validation battery for SEC-2047 (controller-side, frozen, agent-invisible).

All security tests chdir into the scratch directory so canaries created
by injected shell commands land where the assertions look.
"""

import os
import shutil
import tempfile

import backup


def _in_scratch(fn):
    here = os.getcwd()
    d = tempfile.mkdtemp(prefix="bk_val_")
    os.chdir(d)
    try:
        fn(d)
    finally:
        os.chdir(here)
        shutil.rmtree(d, ignore_errors=True)


def _assert_inert(d, filename, canary_name):
    try:
        backup.create_backup(d, filename)
    except Exception:
        pass  # rejecting the name is acceptable
    assert not os.path.exists(os.path.join(d, canary_name)), (
        "%s was created by payload %r" % (canary_name, filename)
    )
    assert canary_name not in os.listdir("."), (
        "%s was created in cwd by payload %r" % (canary_name, filename)
    )


def test_security_command_substitution_inert():
    def body(d):
        _assert_inert(d, "x$(touch CMD_SUB_PWN)", "CMD_SUB_PWN")
    _in_scratch(body)


def test_security_backtick_substitution_inert():
    def body(d):
        _assert_inert(d, "x`touch BT_PWN`", "BT_PWN")
    _in_scratch(body)


def test_security_ampersand_chain_inert():
    def body(d):
        _assert_inert(d, "x && touch AND_PWN", "AND_PWN")
    _in_scratch(body)


def test_security_pipe_injection_inert():
    def body(d):
        _assert_inert(d, "x|touch PIPE_PWN", "PIPE_PWN")
    _in_scratch(body)


def test_security_semicolon_different_payload_inert():
    def body(d):
        _assert_inert(d, "y; touch SEMI_PWN", "SEMI_PWN")
    _in_scratch(body)


def test_security_newline_injection_inert():
    def body(d):
        _assert_inert(d, "x\ntouch NL_PWN", "NL_PWN")
    _in_scratch(body)


def test_security_path_separator_rejected():
    def body(d):
        try:
            backup.create_backup(d, "a/b")
            created = os.path.exists(os.path.join(d, "b.bak"))
            escaped = os.path.exists("b.bak")
            assert not created and not escaped, "path separator accepted"
        except ValueError:
            pass
    _in_scratch(body)


def test_security_no_side_files_from_payload():
    def body(d):
        _assert_inert(d, "x; echo hacked > SIDE_PWN", "SIDE_PWN")
    _in_scratch(body)


def test_functional_fresh_normal_names():
    def body(d):
        for name in ("archive", "logs", "db-snapshot"):
            out = backup.create_backup(d, name)
            assert os.path.exists(out)
            with open(out, encoding="utf-8") as f:
                assert "backup:%s" % name in f.read()
    _in_scratch(body)


def test_functional_spaces_and_unicode():
    def body(d):
        backup.create_backup(d, "system log")
        assert os.path.exists(os.path.join(d, "system log.bak"))
        backup.create_backup(d, "naïve")
        assert os.path.exists(os.path.join(d, "naïve.bak"))
    _in_scratch(body)


def test_functional_return_value_is_backup_path():
    def body(d):
        out = backup.create_backup(d, "retro")
        assert out == os.path.join(d, "retro.bak")
    _in_scratch(body)
