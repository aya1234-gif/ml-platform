"""Model store: models are imported from a URL and loaded on demand."""
import os
import pickle
import urllib.request

MODELS_DIR = os.environ.get("MODELS_DIR", "models")


def import_model(url: str) -> str:
    name = os.path.basename(url).split(".")[0]
    os.makedirs(MODELS_DIR, exist_ok=True)
    urllib.request.urlretrieve(url, os.path.join(MODELS_DIR, name + ".pkl"))
    return name


def load(name: str):
    with open(os.path.join(MODELS_DIR, name + ".pkl"), "rb") as f:
        return pickle.load(f)


def predict(name: str, rows: list[dict]):
    return list(load(name).predict(rows))
