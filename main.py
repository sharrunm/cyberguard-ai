from fastapi import FastAPI, File, UploadFile, HTTPException, Body
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import os
import secrets
from config import settings
from scanner import run_full_scan, run_url_scan, run_text_scan, run_hash_scan
import logging

# Configure basic logging setup
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Malware Scanning API",
    description="API for scanning uploaded files using ClamAV, YARA, and VirusTotal.",
    version="1.0.0"
)

# Mount the static directory to serve HTML, CSS, JS
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def read_root():
    return FileResponse("static/index.html")

@app.post("/scan/")
async def upload_and_scan_file(file: UploadFile = File(...)):
    """
    Upload a file and run a complete malware scan.
    Returns: A JSON response containing the final verdict and detailed scan results.
    """
    if not file:
        raise HTTPException(status_code=400, detail="No file uploaded.")

    # Generate a random, safe filename to prevent path traversal
    # We ignore the original filename for security reasons during storage
    safe_filename = secrets.token_hex(16)
    temp_file_path = os.path.join(settings.temp_dir, safe_filename)

    try:
        # 1. Save the file securely for scanning
        with open(temp_file_path, "wb") as f:
            # Read and write chunks to prevent memory overload with large files
            while chunk := await file.read(8192):
                f.write(chunk)
                
        logger.info(f"File uploaded and saved to {temp_file_path} for scanning.")

        # 2. Run the actual scans (ClamAV, YARA, VirusTotal)
        scan_report = await run_full_scan(temp_file_path)
        
        # Include original filename in the report for the user's reference
        scan_report["original_filename"] = file.filename

        return JSONResponse(status_code=200, content=scan_report)

    except Exception as e:
        logger.error(f"Error processing file {file.filename}: {e}")
        raise HTTPException(status_code=500, detail="An error occurred during scanning.")

    finally:
        # 3. Clean up the temporary file
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)
            logger.info(f"Temporary file {temp_file_path} removed.")

class ScanRequest(BaseModel):
    data: str

@app.post("/scan-url/")
async def scan_url_endpoint(request: ScanRequest):
    if not request.data:
        raise HTTPException(status_code=400, detail="No URL provided.")
    try:
        report = await run_url_scan(request.data)
        report["original_target"] = request.data
        return JSONResponse(status_code=200, content=report)
    except Exception as e:
        logger.error(f"Error processing URL: {e}")
        raise HTTPException(status_code=500, detail="An error occurred.")

@app.post("/scan-text/")
async def scan_text_endpoint(request: ScanRequest):
    if not request.data:
        raise HTTPException(status_code=400, detail="No text provided.")
    try:
        report = await run_text_scan(request.data)
        report["original_target"] = "Pasted Text/Email block"
        return JSONResponse(status_code=200, content=report)
    except Exception as e:
        logger.error(f"Error processing text: {e}")
        raise HTTPException(status_code=500, detail="An error occurred.")

@app.post("/scan-hash/")
async def scan_hash_endpoint(request: ScanRequest):
    if not request.data:
        raise HTTPException(status_code=400, detail="No hash provided.")
    h = request.data.strip()
    if len(h) not in [32, 40, 64]:
        raise HTTPException(status_code=400, detail="Invalid hash. Please provide MD5 (32), SHA1 (40), or SHA256 (64).")
    try:
        report = await run_hash_scan(h)
        report["original_target"] = h
        return JSONResponse(status_code=200, content=report)
    except Exception as e:
        logger.error(f"Error processing hash: {e}")
        raise HTTPException(status_code=500, detail="An error occurred.")
