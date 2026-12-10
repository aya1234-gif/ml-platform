import os
import pickle
import tempfile
import unittest

from api import model_store


class ThresholdModel:
    """Stands in for a trained model (scikit-learn objects are pickled the same way)."""
    def __init__(self, threshold):
        self.threshold = threshold

    def predict(self, rows):
        return [int(r["score"] > self.threshold) for r in rows]


class ModelStore(unittest.TestCase):
    def test_saved_model_predicts(self):
        model_store.MODELS_DIR = tempfile.mkdtemp()
        with open(os.path.join(model_store.MODELS_DIR, "churn.pkl"), "wb") as f:
            pickle.dump(ThresholdModel(0.5), f)
        self.assertEqual(model_store.predict("churn", [{"score": 0.9}, {"score": 0.1}]), [1, 0])
