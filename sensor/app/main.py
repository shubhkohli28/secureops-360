from datetime import datetime, timezone
import hmac
import logging
import os
from threading import Lock

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool

from app.schemas import CaptureRequest, CaptureResponse, PcapAnalysis
from app.services.pcap import MAX_UPLOAD_BYTES, PcapLimitError, analyze_pcap

logger = logging.getLogger(__name__)
live_capture = Lock()
pcap_analysis = Lock()

app = FastAPI(
    title="SecureOps 360 Sensor",
    description="Network capture and security analysis service",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def authenticate(request: Request) -> None:
    token = os.getenv("SENSOR_TOKEN")
    if not token:
        raise HTTPException(status_code=503, detail="Sensor authentication is not configured.")
    supplied = request.headers.get("authorization", "")
    if not hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
        raise HTTPException(status_code=401, detail="Sensor authentication required.")


def offline_only() -> bool:
    return os.getenv("SENSOR_OFFLINE_ONLY") == "1"


def approved_interfaces() -> list[str]:
    from app.services.packet_capture import list_network_interfaces

    configured = {interface.strip() for interface in os.getenv("SENSOR_CAPTURE_INTERFACES", "eth0").split(",")}
    return [interface for interface in list_network_interfaces() if interface in configured]


@app.get("/health")
def health_check():
    return {
        "service": "secureops-sensor",
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/interfaces", response_model=list[str], dependencies=[Depends(authenticate)])
def get_interfaces() -> list[str]:
    if offline_only():
        return []
    try:
        return approved_interfaces()
    except PermissionError as error:
        raise HTTPException(status_code=503, detail="Live capture is unavailable on this host.") from error


def run_capture(request: CaptureRequest) -> CaptureResponse:
    from app.services.packet_capture import capture_network_packets

    if not live_capture.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Another live capture is in progress.")
    try:
        return capture_network_packets(request)
    finally:
        live_capture.release()


@app.post("/capture", response_model=CaptureResponse, dependencies=[Depends(authenticate)])
async def create_capture(request: CaptureRequest) -> CaptureResponse:
    if offline_only():
        raise HTTPException(status_code=403, detail="Live capture is disabled on this sensor.")
    try:
        if request.interface not in approved_interfaces():
            raise HTTPException(status_code=400, detail="The interface is not enabled for capture.")
        return await run_in_threadpool(run_capture, request)
    except HTTPException:
        raise
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    except PermissionError as error:
        raise HTTPException(status_code=403, detail="The sensor lacks packet-capture permission.") from error
    except Exception as error:
        logger.exception("Live packet capture failed")
        raise HTTPException(status_code=500, detail="Packet capture failed.") from error


@app.post("/pcap", response_model=PcapAnalysis, dependencies=[Depends(authenticate)])
async def upload_pcap(request: Request) -> PcapAnalysis:
    if not pcap_analysis.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Another capture upload is being analyzed.")
    try:
        hosted = offline_only()
        byte_limit = 4_000_000 if hosted else MAX_UPLOAD_BYTES
        size_label = "4 MB" if hosted else "8 MiB"
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > byte_limit:
                raise HTTPException(status_code=413, detail=f"Capture files must be {size_label} or smaller.")
            data.extend(chunk)
        return await run_in_threadpool(analyze_pcap, bytes(data))
    except PcapLimitError as error:
        raise HTTPException(status_code=413, detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    finally:
        pcap_analysis.release()
