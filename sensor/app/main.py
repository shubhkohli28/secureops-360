from datetime import datetime, timezone
import logging

from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.schemas import CaptureRequest, CaptureResponse
from app.services.packet_capture import (
    capture_network_packets,
    list_network_interfaces,
)


# This logger records sensor failures without exposing internal errors to users.
logger = logging.getLogger(__name__)


# This object configures the SecureOps 360 sensor API.
app = FastAPI(
    title="SecureOps 360 Sensor",
    description="Network capture and security analysis service",
    version="1.0.0",
)


# This model defines the health-check response.
class HealthResponse(BaseModel):
    service: str
    status: str
    timestamp: str


# This endpoint reports whether the Python sensor is running.
@app.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    return HealthResponse(
        service="secureops-sensor",
        status="healthy",
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


# This endpoint lists the network interfaces available to Scapy.
@app.get("/interfaces", response_model=list[str])
def get_interfaces() -> list[str]:
    return list_network_interfaces()


# This endpoint performs a time-limited live network capture.
@app.post("/capture", response_model=CaptureResponse)
async def create_capture(
    request: CaptureRequest,
) -> CaptureResponse:
    try:
  # Run blocking Scapy capture work in a worker thread.
        return await run_in_threadpool(
            capture_network_packets,
            request,
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        ) from error

    except PermissionError as error:
        raise HTTPException(
            status_code=403,
            detail="The sensor does not have packet-capture permission.",
        ) from error

    except Exception as error:
        logger.exception("Live packet capture failed")

        raise HTTPException(
            status_code=500,
            detail="Packet capture failed. Check the interface and sensor permissions.",
        ) from error