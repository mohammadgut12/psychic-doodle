from fastapi import FastAPI
from fastapi.responses import JSONResponse
from datetime import datetime

app = FastAPI()

@app.get("/")
async def root():
    return {"message": "Hello FastAPI!", "status": "ok"}

@app.get("/test")
async def test():
    data = {
        "timestamp": datetime.now().isoformat(),
        "endpoint": "test",
        "works": True
    }
    return JSONResponse(content=data)
