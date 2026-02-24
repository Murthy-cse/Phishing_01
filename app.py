"""
Phishing-Initiated Double Extortion Detection and Prevention System
Main FastAPI application - serves API and static frontend.

Educational simulation only. No real malware. All attacks are simulated.
"""

import json
import csv
import io
import sys
from pathlib import Path
from datetime import datetime
from contextlib import asynccontextmanager

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

# Ensure project root in path
sys_path = Path(__file__).resolve().parent
if str(sys_path) not in sys.path:
    sys.path.insert(0, str(sys_path))

from database import init_db, log_security_event, get_recent_events, get_event_stats, get_all_events_for_export, get_events_timeline, get_events_by_module
from modules.phishing_detector import analyze_email
from modules.attachment_scanner import scan_attachment
from modules.network_monitor import simulate_network_activity
from modules.ransomware_detector import simulate_ransomware_behavior, analyze_encryption_behavior
from modules.credential_theft import simulate_credential_theft
from modules.double_extortion_engine import compute_risk_score
from modules.url_scanner import scan_url
from modules.prevention_engine import (
    quarantine_email,
    block_ip,
    block_url,
    generate_firewall_rules,
    apply_mitigation,
    get_prevention_status,
    clear_blocks,
)
from modules.auto_prevention import (
    check_and_apply,
    get_auto_prevention_config,
    update_auto_prevention_config,
    enable_auto_prevention,
    disable_auto_prevention,
    get_auto_prevention_actions,
)
from modules.auth import (
    generate_api_key,
    validate_api_key,
    revoke_api_key,
    list_api_keys,
    verify_api_key,
)
from modules.notifications import (
    send_security_alert,
    notify_phishing_detected,
    notify_ransomware_alert,
    notify_data_exfiltration,
    get_notification_config,
    set_webhook,
    add_email_recipient,
    remove_email_recipient,
    set_notification_threshold,
    enable_notifications,
    disable_notifications,
    get_notification_history,
)
from config import DATABASE_PATH


# ==================== Real-Time WebSocket Manager ====================
from typing import Dict, Set
import asyncio
import json
from datetime import datetime


class ConnectionManager:
    """Manages WebSocket connections for real-time updates."""
    
    def __init__(self):
        self.active_connections: Dict[str, Set] = {
            "events": set(),      # Security events stream
            "notifications": set(),  # Real-time alerts
            "stats": set(),       # Dashboard stats updates
        }
    
    async def connect(self, websocket, channel: str = "events"):
        """Accept and track a new WebSocket connection."""
        await websocket.accept()
        if channel not in self.active_connections:
            self.active_connections[channel] = set()
        self.active_connections[channel].add(websocket)
    
    def disconnect(self, websocket, channel: str = "events"):
        """Remove a WebSocket connection."""
        if channel in self.active_connections:
            self.active_connections[channel].discard(websocket)
    
    async def send_personal_message(self, message: dict, websocket):
        """Send a message to a specific client."""
        try:
            await websocket.send_text(json.dumps(message))
        except Exception:
            pass  # Connection may be closed
    
    async def broadcast(self, message: dict, channel: str = "events"):
        """Broadcast a message to all clients in a channel."""
        if channel not in self.active_connections:
            return
        
        disconnected = set()
        for connection in self.active_connections[channel]:
            try:
                await connection.send_text(json.dumps(message))
            except Exception:
                disconnected.add(connection)
        
        # Clean up disconnected clients
        for conn in disconnected:
            self.active_connections[channel].discard(conn)


# Global connection manager
manager = ConnectionManager()


async def broadcast_security_event(event_data: dict):
    """Broadcast a new security event to all connected clients."""
    await manager.broadcast({
        "type": "security_event",
        "timestamp": datetime.now().isoformat(),
        "data": event_data
    }, channel="events")
    
    # Also broadcast as notification if severity is high
    if event_data.get("severity") in ["Critical", "High"]:
        await manager.broadcast({
            "type": "alert",
            "timestamp": datetime.now().isoformat(),
            "data": event_data
        }, channel="notifications")


def broadcast_security_event_sync(event_data: dict):
    """Synchronous wrapper for broadcast - schedules async broadcast properly."""
    try:
        loop = asyncio.get_running_loop()
        # Schedule the async broadcast
        loop.call_soon(lambda: asyncio.create_task(broadcast_security_event(event_data)))
    except RuntimeError:
        # No running loop - try to create one
        try:
            import asyncio
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(broadcast_security_event(event_data))
            loop.close()
        except Exception:
            pass


async def broadcast_stats_update():
    """Broadcast updated stats to all dashboard clients."""
    try:
        from database import get_event_stats
        stats = get_event_stats()
        await manager.broadcast({
            "type": "stats_update",
            "timestamp": datetime.now().isoformat(),
            "data": {"stats": stats}
        }, channel="stats")
    except Exception:
        pass


# Keep broadcast function for use after app is created


app = FastAPI(
    title="Double Extortion Detection & Prevention System",
    description="""
## Educational Simulation - Phishing, TrickBot-style Malware, Credential Theft, Exfiltration, Ransomware

This is an **educational simulation** of a Phishing-Initiated Double Extortion Detection and Prevention System.

### Features:
- **Email Phishing Detection** - Analyze emails for phishing indicators using ML and rules
- **Attachment Scanner** - Detect macro-enabled files and suspicious attachments
- **URL Scanner** - Scan URLs for phishing patterns and brand impersonation
- **Network Monitor** - Detect unusual outbound traffic and data exfiltration
- **Credential Theft Detection** - Simulate TrickBot-style credential dumping
- **Ransomware Detection** - Detect bulk file encryption behavior
- **Double Extortion Risk Engine** - Correlate multiple attack signals
- **Prevention Actions** - Quarantine, block IPs/URLs, generate firewall rules
- **Auto-Prevention** - Automatic mitigation based on thresholds
- **Notifications** - Webhook and email notifications (simulated)
- **Real-Time Updates** - WebSocket support for live event streaming

### Important:
This is a simulation for educational purposes only. No real malware or attacks are performed.

### API Documentation:
Visit `/docs` for interactive API documentation.
    """,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve static files (frontend)
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_DIR.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ==================== Lifespan and WebSocket Setup ====================


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database on startup."""
    # Set up real-time event broadcasting (use sync wrapper)
    from database import set_broadcast_callback
    set_broadcast_callback(broadcast_security_event_sync)
    
    init_db()
    yield
    # Cleanup on shutdown if needed


# Set up lifespan on the app
app.router.lifespan_context = lifespan


# ==================== WebSocket Endpoints ====================


@app.websocket("/ws/events")
async def websocket_events(websocket):
    """WebSocket endpoint for real-time security events stream."""
    await manager.connect(websocket, "events")
    try:
        # Send initial connection confirmation
        await manager.send_personal_message({
            "type": "connected",
            "message": "Connected to real-time events stream",
            "timestamp": datetime.now().isoformat()
        }, websocket)
        
        # Send recent events for initial load
        from database import get_recent_events
        recent = get_recent_events(limit=20)
        await manager.send_personal_message({
            "type": "initial_events",
            "data": {"events": recent},
            "timestamp": datetime.now().isoformat()
        }, websocket)
        
        # Keep connection alive and handle incoming messages
        while True:
            try:
                # Wait for messages (ping/pong for keepalive)
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
                message = json.loads(data)
                
                # Handle client requests
                if message.get("type") == "ping":
                    await manager.send_personal_message({
                        "type": "pong",
                        "timestamp": datetime.now().isoformat()
                    }, websocket)
                elif message.get("type") == "get_recent":
                    from database import get_recent_events
                    recent = get_recent_events(limit=message.get("limit", 20))
                    await manager.send_personal_message({
                        "type": "events",
                        "data": {"events": recent},
                        "timestamp": datetime.now().isoformat()
                    }, websocket)
            except asyncio.TimeoutError:
                # Send keepalive ping
                await manager.send_personal_message({
                    "type": "ping",
                    "timestamp": datetime.now().isoformat()
                }, websocket)
    except Exception:
        pass
    finally:
        manager.disconnect(websocket, "events")


@app.websocket("/ws/notifications")
async def websocket_notifications(websocket):
    """WebSocket endpoint for real-time high-priority alerts."""
    await manager.connect(websocket, "notifications")
    try:
        await manager.send_personal_message({
            "type": "connected",
            "message": "Connected to real-time alerts",
            "timestamp": datetime.now().isoformat()
        }, websocket)
        
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
                message = json.loads(data)
                
                if message.get("type") == "ping":
                    await manager.send_personal_message({
                        "type": "pong",
                        "timestamp": datetime.now().isoformat()
                    }, websocket)
            except asyncio.TimeoutError:
                await manager.send_personal_message({
                    "type": "ping",
                    "timestamp": datetime.now().isoformat()
                }, websocket)
    except Exception:
        pass
    finally:
        manager.disconnect(websocket, "notifications")


@app.websocket("/ws/stats")
async def websocket_stats(websocket):
    """WebSocket endpoint for real-time dashboard stats."""
    await manager.connect(websocket, "stats")
    try:
        await manager.send_personal_message({
            "type": "connected",
            "message": "Connected to real-time stats",
            "timestamp": datetime.now().isoformat()
        }, websocket)
        
        # Send initial stats
        from database import get_event_stats
        stats = get_event_stats()
        await manager.send_personal_message({
            "type": "initial_stats",
            "data": {"stats": stats},
            "timestamp": datetime.now().isoformat()
        }, websocket)
        
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
                message = json.loads(data)
                
                if message.get("type") == "ping":
                    await manager.send_personal_message({
                        "type": "pong",
                        "timestamp": datetime.now().isoformat()
                    }, websocket)
                elif message.get("type") == "refresh":
                    from database import get_event_stats
                    stats = get_event_stats()
                    await manager.send_personal_message({
                        "type": "stats",
                        "data": {"stats": stats},
                        "timestamp": datetime.now().isoformat()
                    }, websocket)
            except asyncio.TimeoutError:
                await manager.send_personal_message({
                    "type": "ping",
                    "timestamp": datetime.now().isoformat()
                }, websocket)
    except Exception:
        pass
    finally:
        manager.disconnect(websocket, "stats")


# ==================== API Routes ====================

# Tag definitions for API documentation
tags_metadata = [
    {
        "name": "health",
        "description": "System health and status check endpoints",
    },
    {
        "name": "phishing",
        "description": "Email phishing detection and analysis",
    },
    {
        "name": "attachment",
        "description": "Attachment scanning for malicious files",
    },
    {
        "name": "url",
        "description": "URL scanning for phishing indicators",
    },
    {
        "name": "network",
        "description": "Network activity monitoring",
    },
    {
        "name": "ransomware",
        "description": "Ransomware behavior detection",
    },
    {
        "name": "credentials",
        "description": "Credential theft detection",
    },
    {
        "name": "risk",
        "description": "Double extortion risk assessment",
    },
    {
        "name": "logs",
        "description": "Security event logs and export",
    },
    {
        "name": "prevention",
        "description": "Prevention and mitigation actions",
    },
    {
        "name": "auto-prevention",
        "description": "Automatic prevention configuration",
    },
    {
        "name": "auth",
        "description": "API key authentication",
    },
    {
        "name": "notifications",
        "description": "Notification configuration",
    },
    {
        "name": "simulation",
        "description": "Full attack chain simulation",
    },
]


@app.get("/")
async def root():
    """Serve the main dashboard HTML."""
    index_path = STATIC_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path)
    return {"message": "Double Extortion Detection System API", "docs": "/docs"}


@app.get("/api/health")
async def api_health():
    """Health check endpoint - returns system status."""
    import sqlite3
    
    health_status = {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "checks": {}
    }
    
    # Check database
    try:
        conn = sqlite3.connect(DATABASE_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM security_events")
        event_count = cursor.fetchone()[0]
        conn.close()
        health_status["checks"]["database"] = {
            "status": "ok",
            "events_count": event_count,
        }
    except Exception as e:
        health_status["checks"]["database"] = {
            "status": "error",
            "error": str(e),
        }
        health_status["status"] = "degraded"
    
    # Check ML models
    from config import PHISHING_MODEL_PATH, PHISHING_VECTORIZER_PATH
    ml_status = "ok" if (PHISHING_MODEL_PATH.exists() and PHISHING_VECTORIZER_PATH.exists()) else "not_trained"
    health_status["checks"]["ml_models"] = {
        "status": ml_status,
    }
    
    # Check prevention status
    try:
        from modules.prevention_engine import get_prevention_status
        prevention = get_prevention_status()
        health_status["checks"]["prevention"] = {
            "status": "ok",
            "blocked_ips": len(prevention.get("blocked_ips", [])),
            "blocked_urls": len(prevention.get("blocked_urls", [])),
        }
    except Exception as e:
        health_status["checks"]["prevention"] = {
            "status": "error",
            "error": str(e),
        }
    
    # Check auto-prevention
    try:
        from modules.auto_prevention import get_auto_prevention_config
        config = get_auto_prevention_config()
        health_status["checks"]["auto_prevention"] = {
            "status": "ok" if config.get("enabled") else "disabled",
            "enabled": config.get("enabled", False),
        }
    except Exception as e:
        health_status["checks"]["auto_prevention"] = {
            "status": "error",
            "error": str(e),
        }
    
    # Real-time connections status
    health_status["real_time"] = {
        "events_connections": len(manager.active_connections.get("events", set())),
        "notifications_connections": len(manager.active_connections.get("notifications", set())),
        "stats_connections": len(manager.active_connections.get("stats", set())),
    }
    
    return health_status


# -------- Phishing Detection --------
@app.post("/api/phishing/analyze", tags=["phishing"])
async def api_phishing_analyze(
    subject: str = Form(""),
    body: str = Form(""),
    raw_email: str = Form(""),
    auto_prevent: bool = Form(True),
):
    """Analyze email content for phishing indicators. Optionally scan raw email (headers + body)."""
    try:
        result = analyze_email(subject=subject, body=body, raw_email=raw_email)
        
        # Apply auto-prevention if enabled and threat is high
        auto_prevention_result = None
        if auto_prevent and result.get("phishing_score", 0) > 0:
            auto_prevention_result = check_and_apply("phishing", {
                "subject": subject,
                "sender": raw_email.split("From:")[1].split("\n")[0].strip() if "From:" in raw_email else "Unknown",
                "phishing_score": result.get("phishing_score", 0),
                "indicators": result.get("indicators", []),
            })
        
        log_security_event(
            event_type="phishing_scan",
            module="phishing_detector",
            severity=result.get("risk_level", "Unknown"),
            details=json.dumps(result),
            risk_score=result.get("phishing_score"),
        )
        
        return {
            **result,
            "auto_prevention": auto_prevention_result,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error analyzing email: {str(e)}")


# -------- 2. Attachment Scanner --------
@app.post("/api/attachment/scan", tags=["attachment"])
async def api_attachment_scan(
    filename: str = Form(""),
    content_preview: str = Form(""),
    file: UploadFile = File(None),
):
    """Simulate scanning an attachment for malicious indicators."""
    try:
        fn = (filename or "").strip() or (file.filename if file else "") or "unknown"
        content = content_preview
        if file:
            # Don't actually read file content for safety - use filename only
            pass
        result = scan_attachment(filename=fn, content_preview=content)
        log_security_event(
            event_type="attachment_scan",
            module="attachment_scanner",
            severity="High" if result.get("is_suspicious") else "Low",
            details=json.dumps(result),
            risk_score=result.get("risk_score"),
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error scanning attachment: {str(e)}")


# -------- 1b. URL Scanner --------
@app.post("/api/url/scan", tags=["url"])
async def api_url_scan(url: str = Form(""), auto_prevent: bool = Form(True)):
    """Scan URL for suspicious patterns and phishing indicators."""
    try:
        result = scan_url(url=url)
        
        # Apply auto-prevention if enabled and threat is high
        auto_prevention_result = None
        if auto_prevent and result.get("risk_score", 0) > 0:
            auto_prevention_result = check_and_apply("malicious_url", {
                "url": url,
                "risk_score": result.get("risk_score", 0),
            })
        
        log_security_event(
            event_type="url_scan",
            module="url_scanner",
            severity="High" if result.get("is_suspicious") else "Low",
            details=json.dumps(result),
            risk_score=result.get("risk_score"),
        )
        
        return {
            **result,
            "auto_prevention": auto_prevention_result,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error scanning URL: {str(e)}")


# -------- 3. Network Activity --------
@app.get("/api/network/activity", tags=["network"])
async def api_network_activity():
    """Get simulated network activity events."""
    try:
        events = simulate_network_activity()
        for e in events:
            if e.get("is_suspicious"):
                log_security_event(
                    event_type="network_anomaly",
                    module="network_monitor",
                    severity="High",
                    details=json.dumps(e),
                    risk_score=e.get("data_mb", 0) / 100,
                )
        return {"events": events}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting network activity: {str(e)}")


# -------- 4. Ransomware Behavior --------
@app.get("/api/ransomware/simulate", tags=["ransomware"])
async def api_ransomware_simulate():
    """Simulate ransomware-like file encryption behavior."""
    try:
        result = simulate_ransomware_behavior()
        if result.get("is_alert"):
            log_security_event(
                event_type="ransomware_alert",
                module="ransomware_detector",
                severity="Critical",
                details=json.dumps(result),
                risk_score=result.get("risk_score"),
            )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error simulating ransomware: {str(e)}")


@app.post("/api/ransomware/analyze")
async def api_ransomware_analyze(files_modified: int = Form(...), time_window_sec: int = Form(...)):
    """Analyze encryption behavior parameters."""
    try:
        result = analyze_encryption_behavior(files_modified, time_window_sec)
        log_security_event(
            event_type="ransomware_analysis",
            module="ransomware_detector",
            severity=result.get("severity"),
            details=json.dumps(result),
            risk_score=result.get("risk_score"),
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error analyzing encryption: {str(e)}")


# -------- 5. Double Extortion Risk Engine --------
@app.post("/api/risk/assess")
async def api_risk_assess(
    phishing_score: float = Form(0.0),
    exfil_score: float = Form(0.0),
    encryption_score: float = Form(0.0),
):
    """Compute overall double extortion risk from component scores."""
    result = compute_risk_score(
        phishing_score=phishing_score,
        exfil_score=exfil_score,
        encryption_score=encryption_score,
    )
    log_security_event(
        event_type="risk_assessment",
        module="double_extortion_engine",
        severity=result.get("severity_level"),
        details=json.dumps(result),
        risk_score=result.get("overall_risk_score"),
    )
    return result


# -------- 5b. Credential Theft Simulation --------
@app.get("/api/credentials/simulate", tags=["credentials"])
async def api_credentials_simulate():
    """Simulate credential theft detection (TrickBot-style)."""
    result = simulate_credential_theft()
    if result.get("detected"):
        log_security_event(
            event_type="credential_theft",
            module="credential_theft",
            severity="High",
            details=json.dumps(result),
            risk_score=result.get("risk_score"),
        )
    return result


# -------- 6. Logs --------
@app.get("/api/logs")
async def api_logs(limit: int = 50):
    """Retrieve recent security event logs."""
    events = get_recent_events(limit=limit)
    return {"events": events}


# -------- 6b. Event stats for charts --------
@app.get("/api/stats")
async def api_stats():
    """Get severity distribution for chart visualization."""
    stats = get_event_stats()
    return {"stats": stats}


# -------- 6c. Timeline for charts --------
@app.get("/api/timeline")
async def api_timeline():
    """Get events over time for timeline chart."""
    timeline = get_events_timeline()
    return {"timeline": timeline}


# -------- 6d. Export logs to CSV --------
@app.get("/api/export/logs")
async def api_export_logs():
    """Export security event logs as CSV download."""
    events = get_all_events_for_export()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "event_type", "module", "severity", "details", "risk_score", "created_at"])
    for e in events:
        writer.writerow([
            e.get("id"),
            e.get("event_type"),
            e.get("module"),
            e.get("severity"),
            (e.get("details") or ""),  # Full details preserved for export
            e.get("risk_score"),
            e.get("created_at"),
        ])
    output.seek(0)
    filename = f"security_logs_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


# -------- API for Separate Pages --------

# Phishing Stats & Logs
@app.get("/api/phishing/stats")
async def api_phishing_stats():
    events = get_events_by_module("phishing_detector")
    phishing_count = sum(1 for e in events if e.get("severity") in ["high", "critical"])
    safe_count = len(events) - phishing_count
    return {"total": len(events), "phishing_count": phishing_count, "safe_count": safe_count}

@app.get("/api/phishing/logs")
async def api_phishing_logs(limit: int = 20):
    events = get_events_by_module("phishing_detector")
    return [{"timestamp": e.get("created_at"), "is_phishing": e.get("severity") in ["high", "critical"], "confidence": e.get("risk_score", 0) / 100, "indicators": [e.get("details", "")]} for e in events[:limit]]

# URL Stats & Logs
@app.get("/api/url/stats")
async def api_url_stats():
    events = get_events_by_module("url_scanner")
    malicious_count = sum(1 for e in events if e.get("severity") in ["high", "critical"])
    safe_count = len(events) - malicious_count
    return {"total": len(events), "malicious_count": malicious_count, "safe_count": safe_count}

@app.get("/api/url/logs")
async def api_url_logs(limit: int = 20):
    events = get_events_by_module("url_scanner")
    return [{"timestamp": e.get("created_at"), "url": e.get("details", ""), "is_malicious": e.get("severity") in ["high", "critical"], "risk_level": e.get("severity", "low")} for e in events[:limit]]

# Attachment Stats & Logs
@app.get("/api/attachment/stats")
async def api_attachment_stats():
    events = get_events_by_module("attachment_scanner")
    malicious_count = sum(1 for e in events if e.get("severity") in ["high", "critical"])
    clean_count = len(events) - malicious_count
    return {"total": len(events), "malicious_count": malicious_count, "clean_count": clean_count}

@app.get("/api/attachment/logs")
async def api_attachment_logs(limit: int = 20):
    events = get_events_by_module("attachment_scanner")
    return [{"timestamp": e.get("created_at"), "filename": e.get("details", ""), "is_malicious": e.get("severity") in ["high", "critical"]} for e in events[:limit]]

# Network Stats & Logs
@app.get("/api/network/stats")
async def api_network_stats():
    events = get_events_by_module("network_monitor")
    suspicious_count = sum(1 for e in events if e.get("severity") in ["high", "critical"])
    return {"total": len(events), "suspicious_count": suspicious_count}

@app.get("/api/network/logs")
async def api_network_logs(limit: int = 20):
    events = get_events_by_module("network_monitor")
    return [{"timestamp": e.get("created_at"), "ip": e.get("details", ""), "risk_level": e.get("severity", "low")} for e in events[:limit]]

# Network Scan (for separate page)
@app.post("/api/network/scan")
async def api_network_scan_json():
    """Scan network connections for suspicious activity."""
    try:
        from modules.network_monitor import monitor_network
        result = monitor_network()
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error scanning network: {str(e)}")

# Ransomware Stats & Logs
@app.get("/api/ransomware/stats")
async def api_ransomware_stats():
    events = get_events_by_module("ransomware_detector")
    detected_count = sum(1 for e in events if e.get("severity") in ["high", "critical"])
    clean_count = len(events) - detected_count
    return {"total": len(events), "detected_count": detected_count, "clean_count": clean_count}

@app.get("/api/ransomware/logs")
async def api_ransomware_logs(limit: int = 20):
    events = get_events_by_module("ransomware_detector")
    return [{"timestamp": e.get("created_at"), "file_path": e.get("details", ""), "is_detected": e.get("severity") in ["high", "critical"]} for e in events[:limit]]

# Ransomware Scan (for separate page)
@app.post("/api/ransomware/scan")
async def api_ransomware_scan_json(file_path: str = ""):
    """Scan for ransomware activity."""
    try:
        from modules.ransomware_detector import detect_ransomware
        result = detect_ransomware(file_path)
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error scanning for ransomware: {str(e)}")

# Credential Stats & Logs
@app.get("/api/credential/stats")
async def api_credential_stats():
    events = get_events_by_module("credential_theft")
    detected_count = sum(1 for e in events if e.get("severity") in ["high", "critical"])
    clean_count = len(events) - detected_count
    return {"total": len(events), "detected_count": detected_count, "clean_count": clean_count}

@app.get("/api/credential/logs")
async def api_credential_logs(limit: int = 20):
    events = get_events_by_module("credential_theft")
    return [{"timestamp": e.get("created_at"), "is_detected": e.get("severity") in ["high", "critical"], "threat_type": e.get("details", "")} for e in events[:limit]]

# Credential Theft Scan (for separate page)
@app.post("/api/credential/scan")
async def api_credential_scan_json():
    """Scan for credential theft and keylogger activity."""
    try:
        from modules.credential_theft import detect_credential_theft
        result = detect_credential_theft()
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error scanning for credential theft: {str(e)}")


# -------- 7. Full Attack Simulation --------
@app.post("/api/simulate/attack", tags=["simulation"])
async def api_simulate_attack():
    """
    Run a full simulated attack chain:
    Phishing -> Malware -> Credential theft -> Exfil -> Encryption
    Educational simulation only.
    """
    # Simulate each stage
    phishing_result = analyze_email(
        subject="Urgent: Verify Your Account Now",
        body="Click here immediately to verify your bank account. http://evil-bank.com",
    )
    attachment_result = scan_attachment(
        filename="invoice_march.xlsm",
        content_preview="auto_open shell exec powershell",
    )
    credential_result = simulate_credential_theft()
    network_events = simulate_network_activity()
    exfil_event = next((e for e in network_events if e.get("is_suspicious")), {})
    exfil_score = 0.8 if exfil_event else 0.2
    ransomware_result = simulate_ransomware_behavior()
    
    # Log each component result
    log_security_event(
        event_type="attack_simulation_phishing",
        module="phishing_detector",
        severity=phishing_result.get("risk_level"),
        details=json.dumps(phishing_result),
        risk_score=phishing_result.get("phishing_score"),
    )
    log_security_event(
        event_type="attack_simulation_attachment",
        module="attachment_scanner",
        severity="High" if attachment_result.get("is_suspicious") else "Low",
        details=json.dumps(attachment_result),
        risk_score=attachment_result.get("risk_score"),
    )
    log_security_event(
        event_type="attack_simulation_credentials",
        module="credential_theft",
        severity="High" if credential_result.get("detected") else "Low",
        details=json.dumps(credential_result),
        risk_score=credential_result.get("risk_score"),
    )
    log_security_event(
        event_type="attack_simulation_ransomware",
        module="ransomware_detector",
        severity="Critical" if ransomware_result.get("is_alert") else "Low",
        details=json.dumps(ransomware_result),
        risk_score=ransomware_result.get("risk_score"),
    )
    
    risk_result = compute_risk_score(
        phishing_score=phishing_result.get("phishing_score", 0),
        exfil_score=exfil_score,
        encryption_score=ransomware_result.get("risk_score", 0),
    )
    
    return {
        "phishing": phishing_result,
        "attachment": attachment_result,
        "credentials": credential_result,
        "network": network_events,
        "ransomware": ransomware_result,
        "risk": risk_result,
    }


# -------- Prevention Endpoints --------

@app.get("/api/prevention/status", tags=["prevention"])
async def api_prevention_status():
    """Get current prevention system status."""
    try:
        status = get_prevention_status()
        log_security_event(
            event_type="prevention_status",
            module="prevention_engine",
            severity="INFO",
            details=json.dumps(status),
        )
        return status
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting prevention status: {str(e)}")


@app.post("/api/prevention/quarantine")
async def api_quarantine_email(
    subject: str = Form(""),
    sender: str = Form(""),
    reason: str = Form("Phishing detected"),
    risk_score: float = Form(0.5),
):
    """Quarantine a suspicious email."""
    try:
        result = quarantine_email(subject, sender, reason, risk_score)
        log_security_event(
            event_type="email_quarantined",
            module="prevention_engine",
            severity="Medium",
            details=json.dumps(result),
            risk_score=risk_score,
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error quarantining email: {str(e)}")


@app.post("/api/prevention/block-ip")
async def api_block_ip(
    ip_address: str = Form(...),
    reason: str = Form("Suspicious activity"),
    duration_minutes: int = Form(60),
):
    """Block a suspicious IP address."""
    try:
        result = block_ip(ip_address, reason, duration_minutes)
        log_security_event(
            event_type="ip_blocked",
            module="prevention_engine",
            severity="High",
            details=json.dumps(result),
            risk_score=0.8,
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error blocking IP: {str(e)}")


@app.post("/api/prevention/block-url")
async def api_block_url(
    url: str = Form(...),
    reason: str = Form("Malicious URL detected"),
):
    """Block a malicious URL."""
    try:
        result = block_url(url, reason)
        log_security_event(
            event_type="url_blocked",
            module="prevention_engine",
            severity="High",
            details=json.dumps(result),
            risk_score=0.7,
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error blocking URL: {str(e)}")


@app.post("/api/prevention/mitigate")
async def api_apply_mitigation(
    threat_type: str = Form(...),
    threat_data: str = Form("{}"),
):
    """Apply mitigation based on threat type."""
    try:
        data = json.loads(threat_data) if isinstance(threat_data, str) else threat_data
        result = apply_mitigation(threat_type, data)
        log_security_event(
            event_type="mitigation_applied",
            module="prevention_engine",
            severity="Medium",
            details=json.dumps(result),
            risk_score=0.6,
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error applying mitigation: {str(e)}")


@app.post("/api/prevention/generate-firewall-rules")
async def api_generate_firewall_rules():
    """Generate firewall rules from current network events."""
    try:
        events = simulate_network_activity()
        rules = generate_firewall_rules(events)
        log_security_event(
            event_type="firewall_rules_generated",
            module="prevention_engine",
            severity="INFO",
            details=json.dumps({"rules_count": len(rules)}),
        )
        return {"rules": rules, "count": len(rules)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating rules: {str(e)}")


@app.post("/api/prevention/clear")
async def api_clear_blocks():
    """Clear all prevention blocks (for testing)."""
    try:
        result = clear_blocks()
        log_security_event(
            event_type="blocks_cleared",
            module="prevention_engine",
            severity="INFO",
            details=json.dumps(result),
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error clearing blocks: {str(e)}")


# -------- Auto-Prevention Endpoints --------

@app.get("/api/auto-prevention/status", tags=["auto-prevention"])
async def api_auto_prevention_status(api_key: str = Depends(verify_api_key)):
    """Get auto-prevention configuration and status."""
    try:
        config = get_auto_prevention_config()
        actions = get_auto_prevention_actions()
        return {
            "config": config,
            "recent_actions": actions,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/auto-prevention/enable")
async def api_enable_auto_prevention():
    """Enable auto-prevention."""
    try:
        result = enable_auto_prevention()
        log_security_event(
            event_type="auto_prevention_enabled",
            module="auto_prevention",
            severity="INFO",
            details=json.dumps(result),
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/auto-prevention/disable")
async def api_disable_auto_prevention():
    """Disable auto-prevention."""
    try:
        result = disable_auto_prevention()
        log_security_event(
            event_type="auto_prevention_disabled",
            module="auto_prevention",
            severity="INFO",
            details=json.dumps(result),
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/auto-prevention/config")
async def api_update_auto_prevention_config(
    config: dict = Form(...),
    api_key: str = Depends(verify_api_key),
):
    """Update auto-prevention configuration."""
    try:
        result = update_auto_prevention_config(config)
        log_security_event(
            event_type="auto_prevention_config_updated",
            module="auto_prevention",
            severity="INFO",
            details=json.dumps(result),
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


# -------- Authentication Endpoints --------

@app.get("/api/auth/status", tags=["auth"])
async def api_auth_status():
    """Get authentication status."""
    keys = list_api_keys()
    return {
        "auth_enabled": len(keys) > 0,
        "api_keys_count": len(keys),
    }


@app.post("/api/auth/generate-key")
async def api_generate_key(name: str = Form("default"), expires_days: int = Form(30)):
    """Generate a new API key."""
    try:
        result = generate_api_key(name=name, expires_days=expires_days)
        log_security_event(
            event_type="api_key_generated",
            module="auth",
            severity="INFO",
            details=f"Generated API key: {name}",
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.get("/api/auth/keys")
async def api_list_keys(api_key: str = Depends(verify_api_key)):
    """List all API keys (without showing the actual keys)."""
    try:
        return {"keys": list_api_keys()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/auth/revoke-key")
async def api_revoke_key(key_name: str = Form(...), api_key: str = Depends(verify_api_key)):
    """Revoke an API key by name."""
    try:
        # Find key by name and revoke it
        keys = list_api_keys()
        for k in keys:
            if k["name"] == key_name:
                # In production, implement proper key lookup
                return {"success": True, "message": f"Key '{key_name}' marked for revocation"}
        return {"success": False, "message": f"Key '{key_name}' not found"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


# -------- Notification Endpoints --------

@app.get("/api/notifications/status", tags=["notifications"])
async def api_notifications_status():
    """Get notification configuration and status."""
    try:
        return get_notification_config()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/notifications/webhook")
async def api_set_webhook(url: str = Form(...)):
    """Set webhook URL for notifications."""
    try:
        return set_webhook(url)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/notifications/email")
async def api_add_email(email: str = Form(...)):
    """Add email recipient for notifications."""
    try:
        return add_email_recipient(email)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.delete("/api/notifications/email")
async def api_remove_email(email: str = Form(...)):
    """Remove email recipient."""
    try:
        return remove_email_recipient(email)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/notifications/threshold")
async def api_set_threshold(severity: str = Form(...)):
    """Set notification severity threshold."""
    try:
        return set_notification_threshold(severity)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/notifications/enable")
async def api_enable_notifications():
    """Enable notifications."""
    try:
        return enable_notifications()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.post("/api/notifications/disable")
async def api_disable_notifications():
    """Disable notifications."""
    try:
        return disable_notifications()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


@app.get("/api/notifications/history")
async def api_notification_history(limit: int = 50):
    """Get notification history."""
    try:
        return {"history": get_notification_history(limit)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)


# -------- Additional Pages --------

@app.get("/about", response_class=HTMLResponse)
async def about():
    """About page."""
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>About - Double Extortion Detection System</title>
        <link rel="stylesheet" href="/static/styles.css">
    </head>
    <body>
        <div class="page-container">
            <header class="header">
                <div class="header-left">
                    <div class="logo">
                        <span class="icon">🛡️</span>
                        <h1>About</h1>
                    </div>
                </div>
            </header>
            <main class="main">
                <section class="panel">
                    <h2>About This System</h2>
                    <p>This is an <strong>educational simulation</strong> of a Phishing-Initiated Double Extortion Detection and Prevention System.</p>
                    <p>The system demonstrates how organizations can detect and prevent cyber attacks including:</p>
                    <ul>
                        <li>Phishing emails</li>
                        <li>Malicious attachments</li>
                        <li>Suspicious URLs</li>
                        <li>Network anomalies</li>
                        <li>Credential theft attempts</li>
                        <li>Ransomware behavior</li>
                    </ul>
                    <p><strong>Important:</strong> This is a simulation for educational purposes only. No real malware or attacks are performed.</p>
                    <p>All detection is rule-based and ML-based simulation. The system is designed for security awareness training and demonstration.</p>
                    <br>
                    <a href="/" class="btn btn-primary">Back to Dashboard</a>
                </section>
            </main>
            <footer class="footer">
                Educational simulation only. @KothagundlaMurthy
                <div class="footer-links">
                    <a href="/about">About</a>
                    <a href="/privacy">Privacy</a>
                    <a href="/contact">Contact</a>
                </div>
            </footer>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@app.get("/privacy", response_class=HTMLResponse)
async def privacy():
    """Privacy policy page."""
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Privacy Policy - Double Extortion Detection System</title>
        <link rel="stylesheet" href="/static/styles.css">
    </head>
    <body>
        <div class="page-container">
            <header class="header">
                <div class="header-left">
                    <div class="logo">
                        <span class="icon">🛡️</span>
                        <h1>Privacy Policy</h1>
                    </div>
                </div>
            </header>
            <main class="main">
                <section class="panel">
                    <h2>Privacy Policy</h2>
                    <p><strong>Last Updated:</strong> 2026</p>
                    
                    <h3>Data Collection</h3>
                    <p>This system is an <strong>educational simulation</strong>. It does not collect, store, or transmit any real personal data or sensitive information.</p>
                    
                    <h3>Simulation Data</h3>
                    <p>All data processed by this system is:</p>
                    <ul>
                        <li>Simulated/fake data for demonstration purposes</li>
                        <li>Generated randomly for educational simulations</li>
                        <li>Not stored persistently (except in local SQLite for demo logs)</li>
                        <li>Not transmitted to any external servers</li>
                    </ul>
                    
                    <h3>Local Storage</h3>
                    <p>The system uses a local SQLite database to store security event logs locally on your machine. This data is not shared with any third parties.</p>
                    
                    <h3>Cookies</h3>
                    <p>This system does not use cookies or tracking technologies.</p>
                    
                    <h3>Third-Party Services</h3>
                    <p>This is a standalone educational application. No data is sent to third-party services.</p>
                    
                    <h3>Educational Purpose</h3>
                    <p>This system is designed exclusively for:</p>
                    <ul>
                        <li>Security awareness training</li>
                        <li>Educational demonstrations</li>
                        <li>Research and learning about cyber threats</li>
                    </ul>
                    
                    <h3>Contact</h3>
                    <p>For questions about this privacy policy, please contact us at the contact page.</p>
                    <br>
                    <a href="/" class="btn btn-primary">Back to Dashboard</a>
                </section>
            </main>
            <footer class="footer">
                Educational simulation only. @KothagundlaMurthy
                <div class="footer-links">
                    <a href="/about">About</a>
                    <a href="/privacy">Privacy</a>
                    <a href="/contact">Contact</a>
                </div>
            </footer>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@app.get("/contact", response_class=HTMLResponse)
async def contact():
    """Contact page."""
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Contact - Double Extortion Detection System</title>
        <link rel="stylesheet" href="/static/styles.css">
    </head>
    <body>
        <div class="page-container">
            <header class="header">
                <div class="header-left">
                    <div class="logo">
                        <span class="icon">🛡️</span>
                        <h1>Contact Us</h1>
                    </div>
                </div>
            </header>
            <main class="main">
                <section class="panel">
                    <h2>Contact Information</h2>
                    
                    <h3>Developer</h3>
                    <p><strong>Name:</strong> Kothagundla Murthy</p>
                    <p><strong>Email:</strong> murthy.kothagundla@example.com</p>
                    
                    <h3>About This Project</h3>
                    <p>This is an <strong>educational simulation</strong> of a Phishing-Initiated Double Extortion Detection and Prevention System.</p>
                    <p>The system demonstrates detection and prevention of various cyber threats including phishing, ransomware, and credential theft.</p>
                    
                    <h3>Purpose</h3>
                    <p>This project is designed for:</p>
                    <ul>
                        <li>Security awareness training</li>
                        <li>Educational demonstrations</li>
                        <li>Learning about cyber threat detection</li>
                        <li>Understanding defense mechanisms</li>
                    </ul>
                    
                    <h3>Disclaimer</h3>
                    <p><strong>Important:</strong> This is a simulation for educational purposes only. No real attacks or malware are performed. All data processed is simulated/fake.</p>
                    
                    <h3>Technical Details</h3>
                    <p>Built with:</p>
                    <ul>
                        <li>FastAPI - Web framework</li>
                        <li>Python - Backend logic</li>
                        <li>SQLite - Local database</li>
                        <li>Chart.js - Visualization</li>
                        <li>Machine Learning - Phishing detection</li>
                    </ul>
                    
                    <br>
                    <a href="/" class="btn btn-primary">Back to Dashboard</a>
                </section>
            </main>
            <footer class="footer">
                Educational simulation only. @KothagundlaMurthy
                <div class="footer-links">
                    <a href="/about">About</a>
                    <a href="/privacy">Privacy</a>
                    <a href="/contact">Contact</a>
                </div>
            </footer>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)
