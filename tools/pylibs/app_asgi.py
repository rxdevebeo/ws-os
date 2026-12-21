# ASGI-приложение FastAPI для uvicorn и granian: JSON с валидацией pydantic.
from fastapi import FastAPI
from pydantic import BaseModel
app = FastAPI()
class Item(BaseModel):
    name: str
    qty: int
@app.get("/healthz")
def healthz():
    return {"ok": True}
@app.post("/items")
def items(item: Item):
    return {"name": item.name, "total": item.qty * 2}
