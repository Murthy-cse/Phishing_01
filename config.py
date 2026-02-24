"""
Configuration for the Phishing-Initiated Double Extortion Detection System.
Centralized settings for database, ML model paths, and simulation parameters.
"""

import sys
from pathlib import Path

# Python version requirement
if sys.version_info < (3, 9):
    raise RuntimeError("Python 3.9 or higher is required for this application")

# Project root directory
BASE_DIR = Path(__file__).resolve().parent

# Database configuration
DATABASE_PATH = BASE_DIR / "data" / "security_events.db"

# ML model paths
ML_MODELS_DIR = BASE_DIR / "ml_models"
PHISHING_MODEL_PATH = ML_MODELS_DIR / "phishing_detector.pkl"
PHISHING_VECTORIZER_PATH = ML_MODELS_DIR / "phishing_vectorizer.pkl"
PHISHING_DATASET_PATH = BASE_DIR / "data" / "phishing_emails.csv"

# Simulation parameters (for educational/demo purposes only)
SIMULATION_CONFIG = {
    "file_encryption_threshold": 10,  # Min files to trigger ransomware alert
    "encryption_time_window_sec": 60,  # Time window for rapid file changes
    "data_exfil_threshold_mb": 100,   # MB threshold for exfiltration alert
    "suspicious_ports": [4444, 8080, 31337, 49152],  # Common C2/ransomware ports
}
