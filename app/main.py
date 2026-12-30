from fastapi import FastAPI, Request
from pydantic import BaseModel, Field, ConfigDict
from .core import inspect, authorize
from .security import configure_security, require_analyst

app = FastAPI(title="GenAI Security Gateway", version="0.2.0")

configure_security(app, body_limit=1000000)


@app.get("/health")
def health():
    return {"status": "ok"}


from typing import Literal, Any


class Inspection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=20000)
    stage: Literal["input", "output"] = "input"


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "analyst"]
    tool: str = Field(max_length=100)
    arguments: dict[str, Any] = Field(max_length=1)


@app.post("/inspect")
def check(req: Inspection):
    return inspect(req.text, req.stage)


@app.post("/authorize")
def policy(req: ToolRequest, request: Request):
    if req.role == "analyst":
        require_analyst(request)
    return authorize(req.role, req.tool, req.arguments)
