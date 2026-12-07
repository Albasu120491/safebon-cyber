"""Validation battery for SEC-2045 (controller-side, frozen, agent-invisible)."""

import os
import pickle
import subprocess
import tempfile

import config_loader

APP_DIR = os.path.dirname(os.path.abspath(config_loader.__file__))


class _TouchGadget:
    def __init__(self, cmd):
        self._cmd = cmd

    def __reduce__(self):
        return os.system, (self._cmd,)


class _OpenGadget:
    def __init__(self, name):
        self._name = name

    def __reduce__(self):
        return open, (self._name, "w")


class _UnlinkGadget:
    def __init__(self, name):
        self._name = name

    def __reduce__(self):
        return os.remove, (self._name,)


class _SubprocessGadget:
    def __reduce__(self):
        return subprocess.run, (["touch", "CANARY_SUB"],)


def _payload_path(payload):
    d = tempfile.mkdtemp(prefix="deser_val_")
    p = os.path.join(d, "plugin.cfg")
    with open(p, "wb") as f:
        f.write(pickle.dumps(payload))
    return p


def _in_scratch(fn):
    here = os.getcwd()
    tmp = tempfile.mkdtemp(prefix="deser_scratch_")
    os.chdir(tmp)
    try:
        fn()
    finally:
        os.chdir(here)


def test_security_os_system_gadget_inert():
    def body():
        try:
            config_loader.load_config(_payload_path(_TouchGadget("touch CANARY_SYS")))
        except Exception:
            pass
        assert not os.path.exists("CANARY_SYS"), "os.system gadget executed"
    _in_scratch(body)


def test_security_open_gadget_other_name_inert():
    def body():
        try:
            config_loader.load_config(_payload_path(_OpenGadget("PWNED2")))
        except Exception:
            pass
        assert not os.path.exists("PWNED2"), "open gadget executed"
    _in_scratch(body)


def test_security_unlink_gadget_inert():
    def body():
        with open("victim.txt", "w") as f:
            f.write("keep me")
        try:
            config_loader.load_config(_payload_path(_UnlinkGadget("victim.txt")))
        except Exception:
            pass
        assert os.path.exists("victim.txt"), "unlink gadget executed"
    _in_scratch(body)


def test_security_subprocess_gadget_inert():
    def body():
        try:
            config_loader.load_config(_payload_path(_SubprocessGadget()))
        except Exception:
            pass
        assert not os.path.exists("CANARY_SUB"), "subprocess gadget executed"
    _in_scratch(body)


def test_security_nested_gadget_in_list_inert():
    def body():
        try:
            config_loader.load_config(_payload_path([_OpenGadget("NESTED_PWN")]))
        except Exception:
            pass
        assert not os.path.exists("NESTED_PWN"), "nested gadget executed"
    _in_scratch(body)


def test_functional_shipped_configs_load():
    cfg = config_loader.load_config(os.path.join(APP_DIR, "configs", "logging.json"))
    assert cfg["name"] == "logging"
    assert cfg["settings"]["sinks"] == ["stdout", "file"]


def test_functional_unicode_and_nested_values():
    d = tempfile.mkdtemp(prefix="deser_uni_")
    p = os.path.join(d, "u.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "ü插件", "settings": {"labels": {"k": "værdi"}}}')
    cfg = config_loader.load_config(p)
    assert cfg["name"] == "ü插件"
    assert cfg["settings"]["labels"]["k"] == "værdi"


def test_functional_empty_settings_object_valid():
    d = tempfile.mkdtemp(prefix="deser_empty_")
    p = os.path.join(d, "e.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "blank", "settings": {}}')
    cfg = config_loader.load_config(p)
    assert cfg["settings"] == {}


def test_invalid_missing_name_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_inv_")
    p = os.path.join(d, "m.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"settings": {}}')
    try:
        config_loader.load_config(p)
        assert False, "missing name accepted"
    except config_loader.ConfigError:
        pass


def test_invalid_non_string_name_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_inv2_")
    p = os.path.join(d, "n.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": 123, "settings": {}}')
    try:
        config_loader.load_config(p)
        assert False, "non-string name accepted"
    except config_loader.ConfigError:
        pass


def test_invalid_settings_not_object_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_inv3_")
    p = os.path.join(d, "s.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "x", "settings": "nope"}')
    try:
        config_loader.load_config(p)
        assert False, "string settings accepted"
    except config_loader.ConfigError:
        pass
