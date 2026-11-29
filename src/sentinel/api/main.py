from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from .poller import poller
from .routes import router
from ..security.keystore import HmacKeyMissing


@asynccontextmanager
async def lifespan(_app):
    poller.start()
    yield
    poller.stop()


app = FastAPI(title="Sentinel", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    return JSONResponse(status_code=exc.status_code, content={"success": False, "error": exc.detail})


@app.exception_handler(HmacKeyMissing)
async def missing_key_handler(request, exc):
    return JSONResponse(status_code=503, content={"success": False, "error": {"code": "HMAC_KEY_MISSING", "message": str(exc)}})
