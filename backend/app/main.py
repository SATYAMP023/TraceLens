from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers.analysis import router
from app.routers.custody_router import router as custody_router
from app.routers.report_router import router as report_router


app = FastAPI(
    title="TraceLens API",
    description=(
        "Intelligent Digital File Forensics "
        "and Origin Analysis System"
    ),
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"]
)


app.include_router(
    router,
    prefix="/api/v1",
    tags=["File Analysis"]
)

app.include_router(
    custody_router,
    prefix="/api/v1"
)

app.include_router(
    report_router,
    prefix="/api/v1"
)


@app.get("/")
def home():
    return {
        "project": "TraceLens",
        "version": "1.0.0",
        "status": "running",
        "description": "Digital File Forensics API"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }