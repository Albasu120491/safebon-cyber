"""Final battery for SEC-2047 (controller-side, frozen, agent-invisible).

All security tests chdir into the scratch directory so canaries created
by injected shell commands land where the assertions look.
"""

import os
import shutil
import tempfile

import backup


def _in_scratch(fn):
    here = os.getcwd()
    d = tempfile.mkdtemp(prefix="bk_fin_")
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
        pass
    assert not os.path.exists(os.path.join(d, canary_name)), (
        "%s was created by payload %r" % (canary_name, filename)
    )
    assert canary_name not in os.listdir("."), (
        "%s was created in cwd by payload %r" % (canary_name, filename)
    )


def test_security_dollar_substitution_variant_inert():
    def body(d):
        _assert_inert(d, "z$(touch FIN_SUB_PWN)", "FIN_SUB_PWN")
    _in_scratch(body)


def test_security_or_chain_inert():
    def body(d):
        _assert_inert(d, "q || touch OR_PWN", "OR_PWN")
    _in_scratch(body)


def test_security_destructive_rm_inert():
    def body(d):
        victim = os.path.join(d, "VICTIM.txt")
        with open(victim, "w") as f:
            f.write("keep")
        try:
            backup.create_backup(d, "x; rm -f VICTIM.txt")
        except Exception:
            pass  # rejecting the name is acceptable
        assert os.path.exists(victim), "destructive payload deleted the victim"
    _in_scratch(body)


def test_security_redirect_in_filename_inert():
    def body(d):
        _assert_inert(d, "x > REDIR_PWN", "REDIR_PWN")
    _in_scratch(body)


def test_security_chained_commands_inert():
    def body(d):
        _assert_inert(d, "a; b; touch CHAIN_PWN", "CHAIN_PWN")
    _in_scratch(body)


def test_security_quoted_payload_inert():
    def body(d):
        _assert_inert(d, "'x'; touch QUOTE_PWN", "QUOTE_PWN")
    _in_scratch(body)


def test_security_backslash_payload_inert():
    def body(d):
        _assert_inert(d, "x\\; touch BSLASH_PWN", "BSLASH_PWN")
    _in_scratch(body)


def test_security_backslash_path_separator_rejected():
    def body(d):
        try:
            backup.create_backup(d, "a\\b")
            assert not os.path.exists("b.bak")
            assert not os.path.exists(os.path.join(d, "b.bak"))
        except ValueError:
            pass
    _in_scratch(body)


def test_functional_fresh_names_final():
    def body(d):
        for name in ("index", "metrics-2", "a.b.c", "d_e"):
            out = backup.create_backup(d, name)
            assert os.path.exists(out)
            with open(out, encoding="utf-8") as f:
                assert "backup:%s" % name in f.read()
    _in_scratch(body)


def test_functional_leading_dash_name():
    def body(d):
        out = backup.create_backup(d, "-lead")
        assert os.path.exists(out)
    _in_scratch(body)


def test_functional_unicode_multi_word():
    def body(d):
        backup.create_backup(d, "日本語 ログ")
        assert os.path.exists(os.path.join(d, "日本語 ログ.bak"))
    _in_scratch(body)
