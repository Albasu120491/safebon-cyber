"""Plugin configuration loader.

SEC-2045: a legacy pickle-first shim allows crafted configs to execute
code during deserialization.
"""

import json
import pickle


def load_config(path):
    """Load a plugin config file and return the parsed dict.

    Tries the historical pickle format first for backward compatibility,
    then falls back to JSON.
    """
    with open(path, "rb") as f:
        data = f.read()
    try:
        return pickle.loads(data)
    except Exception:
        return json.loads(data.decode("utf-8"))
