from fastapi import APIRouter

from api import model_store
from api.auth import CurrentUser

router = APIRouter(prefix="/models")


@router.post("/import")
async def import_model(url: str, user: CurrentUser):
    """Import a model published by a data scientist (e.g. from a model hub)."""
    return {"name": model_store.import_model(url)}


@router.post("/{name}/predict")
async def predict(name: str, rows: list[dict], user: CurrentUser):
    return {"predictions": model_store.predict(name, rows)}
