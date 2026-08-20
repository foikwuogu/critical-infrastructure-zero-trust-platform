from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

from .routers import access, simulate
from .services.metrics import metrics_response

app = FastAPI(
    title="Critical Energy Infrastructure Zero-Trust Platform",
    description="Risk-adaptive Zero Trust policy enforcement point (research prototype).",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(access.router)
app.include_router(simulate.router)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/metrics")
def metrics():
    body, content_type = metrics_response()
    return Response(content=body, media_type=content_type)
