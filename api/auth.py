from typing import Annotated

from fastapi import Depends, Header, HTTPException


def get_current_user(authorization: str = Header(default="")):
    """Checks the SSO bearer token (simplified)."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="login required")
    return {"token": authorization[7:]}


CurrentUser = Annotated[dict, Depends(get_current_user)]
