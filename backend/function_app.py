"""Azure Functions v2 entry point — Cyber Incident Manager.

Single FunctionApp that registers all agent Blueprints.
Azure Functions runtime loads this file first and discovers
all HTTP endpoints through the registered blueprints.

Agents (8 functions):
    POST /api/ingest                          — Ingestion Agent (S1-A4)
    GET  /api/ingest/status/{correlationId}   — Pipeline status (S2-B3)
    POST /api/correlate                       — Correlation Agent (S2-A1→S2-A3)
    POST /api/incidents/{id}/classify         — Threat Analysis Agent (S2-B1)
    GET  /api/incidents/{id}/classify         — Threat Analysis Agent (S2-B1)
    GET  /api/incidents/{id}/narrative        — Narrative Builder Agent (S2-B2)
    GET  /api/incidents/{id}/timeline         — Timeline (S2-C3)
    POST /api/orchestrate                     — Orchestrator/Supervisor (S2-B3)
    GET  /api/incidents/{id}/containment      — Containment Planner (S3-A3, stub)
    PATCH /api/incidents/{id}/containment     — Containment Planner (S3-A3, stub)
    POST /api/incidents/{id}/chat             — IR Assistant (S3-B1, stub)
    GET  /api/incidents/{id}/report           — Report Generator (S3-B3, stub)
"""
import azure.functions as func

from ingest.handler import bp as ingest_bp
from correlate.handler import bp as correlate_bp
from threat_analysis.handler import bp as threat_analysis_bp
from narrative.handler import bp as narrative_bp
from orchestrator.handler import bp as orchestrator_bp
from containment.handler import bp as containment_bp
from ir_assistant.handler import bp as ir_assistant_bp
from report.handler import bp as report_bp
from timeline.handler import bp as timeline_bp

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

app.register_functions(ingest_bp)
app.register_functions(correlate_bp)
app.register_functions(threat_analysis_bp)
app.register_functions(narrative_bp)
app.register_functions(orchestrator_bp)
app.register_functions(containment_bp)
app.register_functions(ir_assistant_bp)
app.register_functions(report_bp)
app.register_functions(timeline_bp)
