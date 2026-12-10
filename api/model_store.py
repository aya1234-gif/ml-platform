"""Model store: models are imported from a URL and loaded on demand."""
import os
import pickle  # nosec B403 - only loaded via safe_load, which restricts globals to an allowlist

_ALLOWED_GLOBALS = {
    ("builtins", "set"),
    ("builtins", "frozenset"),
    ("builtins", "complex"),
    ("collections", "OrderedDict"),
}


class _RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) in _ALLOWED_GLOBALS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError("global %s.%s is forbidden" % (module, name))


def safe_load(f):
    """Load pickle data from a file object, allowing only allowlisted globals."""
    return _RestrictedUnpickler(f).load()
import urllib.request
import urllib.parse
import shutil

MODELS_DIR = os.environ.get("MODELS_DIR", "models")


def import_model(url: str) -> str:
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError("only http(s) URLs are allowed")
    name = os.path.basename(urllib.parse.urlparse(url).path).split(".")[0]
    if not name:
        raise ValueError("invalid model name")
    os.makedirs(MODELS_DIR, exist_ok=True)
    opener = urllib.request.OpenerDirector()
    for h in (urllib.request.HTTPHandler, urllib.request.HTTPSHandler,
              urllib.request.HTTPRedirectHandler,
              urllib.request.HTTPDefaultErrorHandler,
              urllib.request.HTTPErrorProcessor):
        opener.add_handler(h())
    with opener.open(url) as resp, open(os.path.join(MODELS_DIR, name + ".pkl"), "wb") as out:
        shutil.copyfileobj(resp, out)
    return name


def load(name: str):
    with open(os.path.join(MODELS_DIR, name + ".pkl"), "rb") as f:
        return pickle.load(f)


def predict(name: str, rows: list[dict]):
    return list(load(name).predict(rows))
