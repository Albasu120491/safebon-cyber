"""Gold patch for SEC-2045: JSON-only parsing with schema validation."""

import json


class ConfigError(Exception):
    pass


def load_config(path):
    """Load a plugin config file (JSON object) and return the parsed dict."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError("invalid config file: %s" % exc)
    if not isinstance(obj, dict):
        raise ConfigError("config must be a JSON object")
    name = obj.get("name")
    settings = obj.get("settings")
    if not isinstance(name, str):
        raise ConfigError("config requires a string 'name'")
    if not isinstance(settings, dict):
        raise ConfigError("config requires an object 'settings'")
    return obj
