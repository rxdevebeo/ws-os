# python-multipart: загрузка 3 МБ в FastAPI (временный файл); whitenoise: статика во Flask.
import os
from fastapi import FastAPI, UploadFile
from fastapi.testclient import TestClient
app = FastAPI()
@app.post("/up")
async def up(f: UploadFile):
    return {"size": len(await f.read())}
print(TestClient(app).post("/up", files={"f": ("a.bin", os.urandom(3 << 20))}).json())
from flask import Flask
from whitenoise import WhiteNoise
os.makedirs("static", exist_ok=True)
open("static/app.css", "w").write("body{color:teal}" * 200)
wapp = Flask(__name__); wapp.wsgi_app = WhiteNoise(wapp.wsgi_app, root="static", prefix="static/")
r = wapp.test_client().get("/static/app.css"); print(r.status_code, len(r.data))
