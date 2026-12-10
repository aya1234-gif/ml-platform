from fastapi import APIRouter

from api.agent_tools.registry import list_tools, save_tool
from api.agent_tools.validate import validate_tool_code
from api.auth import CurrentUser

router = APIRouter(prefix="/tools")


@router.post("/validate")
async def validate(code: str):
    """Called by the tool editor while the user types, to show errors before saving."""
    return {"errors": validate_tool_code(code)}


@router.post("/save")
async def save(name: str, code: str, user: CurrentUser):
    errors = validate_tool_code(code)
    if errors:
        return {"errors": errors}
    save_tool(name, code)
    return {"saved": name}


@router.get("/")
async def tools(user: CurrentUser):
    return {"tools": list_tools()}
