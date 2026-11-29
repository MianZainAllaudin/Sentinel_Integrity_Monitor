from pydantic import BaseModel
from typing import Optional, List, Dict, Any


class ScanStartRequest(BaseModel):
    root_path: str


class EstimateRequest(BaseModel):
    root_path: str
    subpath: str = ""
    max_dirs: int = 5


class IgnoreRulesRequest(BaseModel):
    root_path: str
    folders: List[str]


class JobStartRequest(BaseModel):
    kind: str
    root_path: str
    confirm_large: bool = False


class ScanAcceptRequest(BaseModel):
    scan_id: str
    confirm: bool


class ErrorResponse(BaseModel):
    success: bool = False
    error: Dict[str, str]


class ScanResultResponse(BaseModel):
    success: bool = True
    data: Dict[str, Any]


class HealthResponse(BaseModel):
    success: bool = True
    data: Dict[str, str]
