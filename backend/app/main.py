
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routers.custody_router import router as custody_router
from app.routers.analysis import router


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
        "http://localhost:5173"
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
