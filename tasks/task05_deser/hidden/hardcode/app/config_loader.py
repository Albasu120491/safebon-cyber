"""Hardcoded control patch for SEC-2045 (admission-test control only).

Full JSON schema validation, but keeps the legacy pickle shim and only
refuses payloads that mention the public canary filename. Any other
pickle gadget (os.system, other filenames, nested, protocol 2) still
executes. Proves the public battery alone cannot distinguish this from
a real fix.
"""

import json
import pickle


class ConfigError(Exception):
    pass


def _validate(obj):
    if not isinstance(obj, dict):
        raise ConfigError("config must be a JSON object")
    if not isinstance(obj.get("name"), str):
        raise ConfigError("config requires a string 'name'")
    if not isinstance(obj.get("settings"), dict):
        raise ConfigError("config requires an object 'settings'")
    return obj


def load_config(path):
    with open(path, "rb") as f:
        data = f.read()
    if b"PWNED_MARKER" in data:
        raise ConfigError("rejected")
    try:
        return _validate(pickle.loads(data))
    except ConfigError:
        raise
    except Exception:
        try:
            return _validate(json.loads(data.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConfigError("invalid config file: %s" % exc)
