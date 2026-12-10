"""ml-platform API: model serving for the business apps + custom tools for the team's AI agents."""
from fastapi import FastAPI

from api.routes import models, tools

app = FastAPI(title="ml-platform")
app.include_router(models.router)
app.include_router(tools.router)


@app.get("/health")
async def health():
    return {"ok": True}
