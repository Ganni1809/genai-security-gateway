from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from .core import *

app = FastAPI(title='GenAI Security Gateway', version="0.1.0")

@app.get("/health")
def health():
    return {"status": "ok"}

from typing import Literal, Any
class Inspection(BaseModel):
    text: str = Field(min_length=1,max_length=20000)
    stage: Literal["input","output"] = "input"
class ToolRequest(BaseModel):
    role: Literal["viewer","analyst"]
    tool: str = Field(max_length=100)
    arguments: dict[str,Any]
@app.post("/inspect")
def check(req: Inspection):
    return inspect(req.text,req.stage)
@app.post("/authorize")
def policy(req: ToolRequest):
    return authorize(req.role,req.tool,req.arguments)
