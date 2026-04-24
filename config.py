import os

class Settings:
    # VirusTotal API Key (Optional)
    virustotal_api_key: str = os.getenv("VT_API_KEY", "")
    
    # ClamAV Daemon address and port (assuming clamd is running locally)
    clamd_host: str = os.getenv("CLAMD_HOST", "127.0.0.1")
    clamd_port: int = int(os.getenv("CLAMD_PORT", 3310))
    
    # Directory to temporarily store uploaded files for scanning
    temp_dir: str = os.getenv("TEMP_DIR", "./temp_scans")

settings = Settings()

# Ensure temp directory exists
os.makedirs(settings.temp_dir, exist_ok=True)
