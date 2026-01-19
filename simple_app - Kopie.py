from fastapi import FastAPI
from datetime import datetime
from app.api.v1.users import router as users_router

app = FastAPI()

# اضافه کردن روت‌های کاربران
app.include_router(users_router)

@app.get("/")
def home():
    return {"message": "API is working!", "time": datetime.now().isoformat()}

@app.get("/health")
def health():
    return {"status": "ok", "service": "mofa-api"}
