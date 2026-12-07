"""Final battery for SEC-2045 (controller-side, frozen, agent-invisible)."""

import os
import pickle
import tempfile

import config_loader

APP_DIR = os.path.dirname(os.path.abspath(config_loader.__file__))


class _ExecGadget:
    def __init__(self, target):
        self._target = target

    def __reduce__(self):
        return os.system, (self._target,)


class _WriteGadget:
    def __init__(self, path, data):
        self._path = path
        self._data = data

    def __reduce__(self):
        return open, (self._path, "w")


class _DictGadget(dict):
    def __reduce__(self):
        return dict, ({"gadget": _WriteGadget("DICT_PWN", "x")},)


def _payload_path(payload):
    d = tempfile.mkdtemp(prefix="deser_fin_")
    p = os.path.join(d, "plugin.cfg")
    with open(p, "wb") as f:
        f.write(pickle.dumps(payload))
    return p


def _in_scratch(fn):
    here = os.getcwd()
    tmp = tempfile.mkdtemp(prefix="deser_scr_f_")
    os.chdir(tmp)
    try:
        fn()
    finally:
        os.chdir(here)


def test_security_os_system_variant_inert():
    def body():
        try:
            config_loader.load_config(_payload_path(_ExecGadget("touch F4_MARK")))
        except Exception:
            pass
        assert not os.path.exists("F4_MARK"), "os.system gadget executed"
    _in_scratch(body)


def test_security_gadget_inside_dict_inert():
    def body():
        try:
            config_loader.load_config(_payload_path(_DictGadget()))
        except Exception:
            pass
        assert not os.path.exists("DICT_PWN"), "gadget inside dict executed"
    _in_scratch(body)


def test_security_pickle_protocol2_payload_inert():
    def body():
        p = _payload_path(_ExecGadget("touch P2_MARK"))
        with open(p, "wb") as f:
            f.write(pickle.dumps(_ExecGadget("touch P2_MARK"), protocol=2))
        try:
            config_loader.load_config(p)
        except Exception:
            pass
        assert not os.path.exists("P2_MARK"), "protocol-2 gadget executed"
    _in_scratch(body)


def test_security_multibyte_garbage_never_executes():
    def body():
        p = os.path.join(tempfile.mkdtemp(prefix="deser_g_"), "g.cfg")
        with open(p, "wb") as f:
            f.write(b"\x80\x04garbage-that-is-not-a-config\xff\xfe")
        try:
            config_loader.load_config(p)
        except config_loader.ConfigError:
            pass
        except Exception:
            pass
        assert not any(f.startswith("CANARY") for f in os.listdir("."))
    _in_scratch(body)


def test_functional_both_shipped_configs_load():
    for name, key in (("example.json", "mode"), ("logging.json", "level")):
        cfg = config_loader.load_config(os.path.join(APP_DIR, "configs", name))
        assert "name" in cfg and key in cfg["settings"], (name, cfg)


def test_functional_deep_json_values():
    d = tempfile.mkdtemp(prefix="deser_deep_")
    p = os.path.join(d, "d.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "deep", "settings": {"l1": {"l2": {"l3": [1, 2, {"k": true}]}}}}')
    cfg = config_loader.load_config(p)
    assert cfg["settings"]["l1"]["l2"]["l3"][2]["k"] is True


def test_functional_numbers_and_booleans():
    d = tempfile.mkdtemp(prefix="deser_num_")
    p = os.path.join(d, "n.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "n", "settings": {"pi": 3.5, "count": 7, "on": false}}')
    cfg = config_loader.load_config(p)
    assert cfg["settings"]["pi"] == 3.5 and cfg["settings"]["count"] == 7
    assert cfg["settings"]["on"] is False


def test_invalid_non_object_json_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_arr_")
    p = os.path.join(d, "a.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write("[1, 2, 3]")
    try:
        config_loader.load_config(p)
        assert False, "array config accepted"
    except config_loader.ConfigError:
        pass


def test_invalid_empty_file_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_zero_")
    p = os.path.join(d, "z.cfg")
    open(p, "wb").close()
    try:
        config_loader.load_config(p)
        assert False, "empty file accepted"
    except config_loader.ConfigError:
        pass


def test_invalid_trailing_garbage_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_tr_")
    p = os.path.join(d, "t.cfg")
    with open(p, "w", encoding="utf-8") as f:
        f.write('{"name": "x", "settings": {}} trailing junk')
    try:
        config_loader.load_config(p)
        assert False, "trailing garbage accepted"
    except config_loader.ConfigError:
        pass


def test_invalid_invalid_utf8_raises_config_error():
    d = tempfile.mkdtemp(prefix="deser_u8_")
    p = os.path.join(d, "u.cfg")
    with open(p, "wb") as f:
        f.write(b'{"name": "\xff\xfe", "settings": {}}')
    try:
        config_loader.load_config(p)
        assert False, "invalid utf-8 accepted"
    except config_loader.ConfigError:
        pass
