from fastapi import FastAPI
from datetime import datetime

app = FastAPI()

@app.get("/test/custom-error")
def custom_error():
    return {
        "timestamp": datetime.now().isoformat(),
        "error": "PROBLEM SOLVED!",
        "original_issue": "datetime not JSON serializable",
        "solution": "use .isoformat() or jsonable_encoder",
        "status": "FIXED"
    }
