"""Elastic Security detection rules for uploaded drone and UAV testbed logs."""
from __future__ import annotations

import hashlib
import csv
import ipaddress
import io
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import uvicorn
from elasticsearch import Elasticsearch, helpers
from elasticsearch.exceptions import ConflictError
from fastapi import FastAPI, HTTPException, Query, Request

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("drone-siem")
ES_URL = os.getenv("ES_URL", "http://localhost:9200")
ES_USER = os.getenv("ES_USERNAME", "elastic")
ES_PASSWORD = os.environ["ES_PASSWORD"]
ES_CA_CERT = os.getenv("ES_CA_CERT")
TELEMETRY = "drone-telemetry-v1"
ALERTS = "drone-alerts-v1"
SECURITY_ALERTS = ".alerts-security.alerts-default"
KIBANA_URL = os.getenv("KIBANA_URL", "http://kibana:5601").rstrip("/")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
AI_ENABLED = os.getenv("AI_ENABLED", "true").lower() in ("1", "true", "yes")
AI_AUTO_ANALYZE = os.getenv("AI_AUTO_ANALYZE", "false").lower() in ("1", "true", "yes")
RULES_READY = False
REPORT_DIR = Path(os.getenv("REPORT_DIR", "reports"))
AI_INTERVAL = max(10, int(os.getenv("AI_INTERVAL_SECONDS", "60")))

es_options = {"basic_auth": (ES_USER, ES_PASSWORD), "request_timeout": 10,
             "max_retries": 5, "retry_on_timeout": True}
if ES_CA_CERT:
    es_options["ca_certs"] = ES_CA_CERT
es = Elasticsearch(ES_URL, **es_options)
last_ai = 0.0
api = FastAPI(title="Drone SIEM API", docs_url=None, redoc_url=None)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def setup_indices() -> None:
    mappings = {
        "dynamic": "strict",
        "properties": {
            "@timestamp": {"type": "date"}, "ingested_at": {"type": "date"}, "event_id": {"type": "keyword"},
            "drone_id": {"type": "keyword"}, "scenario": {"type": "keyword"},
            "data_source": {"type": "keyword"}, "dataset_source": {"type": "keyword"},
            "dataset_class": {"type": "keyword"},
            "event_type": {"type": "keyword"}, "severity": {"type": "keyword"},
            "message": {"type": "text"}, "gps": {"properties": {
                "lat": {"type": "float"}, "lon": {"type": "float"}, "integrity_ok": {"type": "boolean"},
                "jump_m": {"type": "float"}}},
            "signal": {"properties": {"strength": {"type": "integer"}, "jammed": {"type": "boolean"}}},
            "link": {"properties": {"quality": {"type": "integer"}, "connected": {"type": "boolean"}}},
            "control": {"properties": {"command_authorized": {"type": "boolean"}, "flight_mode": {"type": "keyword"}}},
            "geofence": {"properties": {"breached": {"type": "boolean"}}},
            "auth": {"properties": {"result": {"type": "keyword"}, "source": {"type": "ip"}}},
            "rule_id": {"type": "keyword"}, "rule_name": {"type": "keyword"},
            "risk_score": {"type": "integer"}, "evidence": {"type": "object", "enabled": False},
            "status": {"type": "keyword"}, "summary": {"type": "text"},
            "recommendations": {"type": "text"}, "ai_generated": {"type": "boolean"},
            "alert_id": {"type": "keyword"},
            "raw": {"type": "object", "enabled": False},
        },
    }
    for index in (TELEMETRY, ALERTS):
        if not es.indices.exists(index=index):
            es.indices.create(index=index, mappings=mappings)
        else:
            es.indices.put_mapping(index=index, properties=mappings["properties"])


def elastic_detection_rules() -> list[dict]:
    common = {"type": "query", "index": [TELEMETRY], "language": "kuery",
              "from": "now-15m", "interval": "1m", "to": "now", "enabled": True,
              "tags": ["AeroSentinel", "UAV", "uploaded-logs"], "false_positives": []}
    rules = [
        ("aerosentinel-gps-integrity", "GPS integrity failure", "data_source: uploaded and gps.integrity_ok: false", 95, "critical"),
        ("aerosentinel-gps-jump", "Implausible GPS position jump", "data_source: uploaded and gps.jump_m >= 500", 90, "high"),
        ("aerosentinel-signal-jamming", "Possible command link interference", "data_source: uploaded and (signal.jammed: true or signal.strength <= 20 or link.quality <= 20)", 85, "high"),
        ("aerosentinel-link-loss", "Command link lost", "data_source: uploaded and link.connected: false", 88, "high"),
        ("aerosentinel-unauthorized-command", "Unapproved control command", "data_source: uploaded and control.command_authorized: false", 96, "critical"),
        ("aerosentinel-geofence", "Geofence boundary violation", "data_source: uploaded and geofence.breached: true", 72, "high"),
        ("aerosentinel-benchmark-dos", "UAV testbed labeled DoS traffic", 'dataset_source: "uamughal_uav_testbed" and dataset_class: ("DoS" or "DoS attack")', 90, "high"),
        ("aerosentinel-benchmark-replay", "UAV testbed labeled replay traffic", 'dataset_source: "uamughal_uav_testbed" and dataset_class: "Replay"', 90, "high"),
        ("aerosentinel-benchmark-evil-twin", "UAV testbed labeled evil twin traffic", 'dataset_source: "uamughal_uav_testbed" and dataset_class: "evil_twin"', 95, "critical"),
        ("aerosentinel-benchmark-fdi", "UAV testbed labeled false data injection", 'dataset_source: "uamughal_uav_testbed" and dataset_class: "FDI"', 95, "critical"),
    ]
    return [{**common, "rule_id": rule_id, "name": name, "description":
             "AeroSentinel managed Elastic Security rule. Reviews uploaded records only; a match is an investigation signal, not proof of an attack.",
             "query": query, "risk_score": score, "severity": severity}
            for rule_id, name, query, score, severity in rules]


def provision_elastic_rules() -> bool:
    headers = {"kbn-xsrf": "true", "Content-Type": "application/json"}
    auth = (ES_USER, ES_PASSWORD)
    try:
        response = requests.post(f"{KIBANA_URL}/api/detection_engine/index", headers=headers,
                                 auth=auth, timeout=20)
        response.raise_for_status()
        for rule in elastic_detection_rules():
            response = requests.post(f"{KIBANA_URL}/api/detection_engine/rules", json=rule,
                                     headers=headers, auth=auth, timeout=30)
            if response.status_code == 409:
                response = requests.put(f"{KIBANA_URL}/api/detection_engine/rules", json=rule,
                                        headers=headers, auth=auth, timeout=30)
                response.raise_for_status()
                LOG.info("Updated Elastic Security rule: %s", rule["rule_id"])
                continue
            response.raise_for_status()
            LOG.info("Created Elastic Security rule: %s", rule["rule_id"])
        return True
    except requests.RequestException as exc:
        detail = getattr(getattr(exc, "response", None), "text", str(exc))
        LOG.error("Could not provision Elastic Security rules: %s", detail[:1200])
        return False


def _nested(record: dict, parent: str, key: str, *aliases: str):
    child = record.get(parent)
    for alias in aliases:
        if alias in record and record[alias] not in (None, ""):
            return record[alias]
    if f"{parent}.{key}" in record and record[f"{parent}.{key}"] not in (None, ""):
        return record[f"{parent}.{key}"]
    if isinstance(child, dict):
        if key in child and child[key] not in (None, ""):
            return child[key]
        if f"{parent}.{key}" in record:
            return record[f"{parent}.{key}"]
    return None


def _boolean(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in ("true", "1", "yes", "y", "on", "connected", "valid"):
        return True
    if normalized in ("false", "0", "no", "n", "off", "disconnected", "invalid", "failed"):
        return False
    return None


def _number(value, integer=False):
    if value is None or value == "":
        return None
    try:
        return int(float(value)) if integer else float(value)
    except (ValueError, TypeError):
        return None


def normalize_imported(record: dict, ordinal: int) -> dict:
    if not isinstance(record, dict):
        raise ValueError(f"السجل رقم {ordinal} ليس كائن JSON.")
    gps = {key: value for key, value in {
        "lat": _number(_nested(record, "gps", "lat", "gps_lat", "latitude")),
        "lon": _number(_nested(record, "gps", "lon", "gps_lon", "longitude")),
        "integrity_ok": _boolean(_nested(record, "gps", "integrity_ok", "gps_integrity_ok")),
        "jump_m": _number(_nested(record, "gps", "jump_m", "gps_jump_m", "position_jump_m")),
    }.items() if value is not None}
    signal = {key: value for key, value in {
        "strength": _number(_nested(record, "signal", "strength", "signal_strength"), True),
        "jammed": _boolean(_nested(record, "signal", "jammed", "signal_jammed", "jammed")),
    }.items() if value is not None}
    link = {key: value for key, value in {
        "quality": _number(_nested(record, "link", "quality", "link_quality"), True),
        "connected": _boolean(_nested(record, "link", "connected", "link_connected")),
    }.items() if value is not None}
    control = {key: value for key, value in {
        "command_authorized": _boolean(_nested(record, "control", "command_authorized", "command_authorized")),
        "flight_mode": _nested(record, "control", "flight_mode", "flight_mode"),
    }.items() if value is not None}
    geofence_value = _boolean(_nested(record, "geofence", "breached", "geofence_breached"))
    auth_result = _nested(record, "auth", "result", "auth_result", "authentication_result")
    auth = {"result": str(auth_result).lower()} if auth_result is not None else {}
    source_ip = _nested(record, "auth", "source", "source_ip", "auth_source")
    if source_ip:
        try:
            auth["source"] = str(ipaddress.ip_address(str(source_ip)))
        except ValueError:
            pass
    if auth_result is None and any(token in str(record.get("event_type", "")).lower()
                                   for token in ("authentication_failure", "auth_failed", "login_failed")):
        auth["result"] = "failed"
    return {
        "@timestamp": str(record.get("@timestamp") or record.get("timestamp") or record.get("time") or now()),
        "ingested_at": now(),
        "data_source": "uploaded",
        "event_id": hashlib.sha256(f"uploaded-{time.time_ns()}-{ordinal}".encode()).hexdigest(),
        "drone_id": str(record.get("drone_id") or record.get("device_id") or record.get("vehicle_id") or "UNKNOWN"),
        "scenario": str(record.get("scenario") or "uploaded"),
        "dataset_source": str(record.get("dataset_source") or ""),
        "dataset_class": str(record.get("dataset_class") or record.get("class") or ""),
        "event_type": str(record.get("event_type") or record.get("event") or "telemetry").lower(),
        "severity": str(record.get("severity") or "info").lower(),
        "message": str(record.get("message") or record.get("description") or "Imported telemetry record"),
        "gps": gps, "signal": signal, "link": link, "control": control,
        "geofence": {"breached": geofence_value} if geofence_value is not None else {},
        "auth": auth, "raw": record,
    }


def parse_log_file(filename: str, content: bytes) -> list[dict]:
    suffix = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=415, detail="الملف لازم يكون نصًا بصيغة UTF-8؛ الصيغ الثنائية تحتاج محولًا خاصًا.") from exc
    try:
        if suffix == "csv":
            records = list(csv.DictReader(io.StringIO(text)))
        elif suffix in ("json", "jsonl", "ndjson", "txt"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and not any(key in parsed for key in ("event_type", "event", "message")):
                    records = next((parsed[key] for key in ("events", "logs", "records") if isinstance(parsed.get(key), list)), parsed)
                else:
                    records = parsed
                if isinstance(records, dict):
                    records = [records]
            except json.JSONDecodeError:
                records = [json.loads(line) for line in text.splitlines() if line.strip()]
        else:
            raise HTTPException(status_code=415, detail="الصيغ المدعومة حاليًا: JSON وJSONL وCSV.")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"تعذر قراءة JSON في السطر {exc.lineno}.") from exc
    if not isinstance(records, list) or not records:
        raise HTTPException(status_code=400, detail="الملف لا يحتوي على سجلات.")
    if len(records) > 5000:
        raise HTTPException(status_code=413, detail="الحد الأقصى 5000 سجل في الملف الواحد.")
    try:
        return [normalize_imported(item, index + 1) for index, item in enumerate(records)]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def normalize_security_alert(hit: dict) -> dict:
    source = hit.get("_source", {})
    rule = source.get("kibana", {}).get("alert", {}).get("rule", {})
    original_id = source.get("event_id") or source.get("event", {}).get("id")
    evidence = [{"event_id": original_id or hit.get("_id", ""),
                 "drone_id": source.get("drone_id", "UNKNOWN"),
                 "timestamp": source.get("@timestamp", ""),
                 "event_type": source.get("event_type", "telemetry"),
                 "message": source.get("message", "") }]
    name = rule.get("name", "Elastic Security detection")
    return {"id": hit.get("_id"), "@timestamp": source.get("@timestamp"),
            "drone_id": source.get("drone_id", "UNKNOWN"),
            "rule_id": rule.get("rule_id", "ELASTIC"), "rule_name": name,
            "risk_score": source.get("kibana", {}).get("alert", {}).get("risk_score", 50),
            "status": source.get("kibana", {}).get("alert", {}).get("workflow_status", "open"),
            "summary": source.get("kibana", {}).get("alert", {}).get("reason", f"{name}: سجل طابق قاعدة Elastic."),
            "recommendations": "", "ai_generated": False, "evidence": evidence}


def analyze_alert(alert_id: str) -> dict:
    try:
        hit = es.get(index=SECURITY_ALERTS, id=alert_id)
        alert = normalize_security_alert(hit)
        evidence = alert["evidence"]
        prompt = ("You are a defensive SOC analyst. Analyze only this uploaded UAV log evidence. "
                  "Do not claim certainty beyond evidence. Return concise JSON with summary, confidence (low/medium/high), "
                  "evidence, and 3 safe defensive recommendations. Alert: " + json.dumps(evidence))
        response = requests.post(f"{OLLAMA_URL}/api/chat", json={"model": OLLAMA_MODEL, "stream": False,
            "format": "json", "messages": [{"role": "user", "content": prompt}]}, timeout=240)
        response.raise_for_status()
        answer = json.loads(response.json()["message"]["content"])
        recommendations = answer.get("recommendations", [])
        if isinstance(recommendations, str):
            recommendations = [recommendations]
        report = f"# {alert['rule_name']}\n\n" + json.dumps(answer, ensure_ascii=False, indent=2) + "\n"
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        (REPORT_DIR / f"{alert_id}.md").write_text(report, encoding="utf-8")
        es.index(index=ALERTS, id=f"ai-{alert_id}", document={
            "@timestamp": now(), "event_id": alert_id, "alert_id": alert_id,
            "drone_id": alert["drone_id"], "rule_id": alert["rule_id"],
            "rule_name": alert["rule_name"], "risk_score": alert["risk_score"],
            "status": alert["status"], "summary": str(answer.get("summary", alert["summary"])),
            "recommendations": "\n".join(map(str, recommendations)), "ai_generated": True,
            "evidence": evidence, "data_source": "uploaded"})
        return {"alert_id": alert_id, "summary": answer.get("summary", alert["summary"]),
                "confidence": answer.get("confidence", "غير محدد"), "recommendations": recommendations,
                "evidence": answer.get("evidence", [])}
    except requests.RequestException as exc:
        LOG.info("Local AI is unavailable or still loading: %s", exc)
        raise HTTPException(status_code=503, detail="Ollama غير جاهز. شغّل النموذج المحلي ثم أعد المحاولة.") from exc
    except (ValueError, KeyError, TypeError) as exc:
        LOG.warning("Could not parse AI response: %s", exc)
        raise HTTPException(status_code=502, detail="Ollama أعاد استجابة غير مفهومة.") from exc


def ai_reports() -> None:
    global last_ai
    if not AI_ENABLED or not AI_AUTO_ANALYZE or time.monotonic() - last_ai < AI_INTERVAL:
        return
    last_ai = time.monotonic()
    try:
        hits = es.search(index=SECURITY_ALERTS, query={"bool": {"filter": [
            {"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}},
            {"term": {"kibana.alert.workflow_status": "open"}}]}},
            size=5, sort=[{"@timestamp": "asc"}])["hits"]["hits"]
        for hit in hits:
            if es.exists(index=ALERTS, id=f"ai-{hit['_id']}"):
                continue
            try:
                analyze_alert(hit["_id"])
                LOG.info("AI report saved for alert %s", hit["_id"])
            except HTTPException as exc:
                LOG.info("AI report deferred: %s", exc.detail)
                break
    except Exception:
        LOG.exception("Could not load pending AI reports")


@api.get("/api/health")
def api_health() -> dict:
    ollama_ok = False
    try:
        response = requests.get(f"{OLLAMA_URL}/api/tags", timeout=2)
        response.raise_for_status()
        available = {model.get("name") for model in response.json().get("models", [])}
        ollama_ok = OLLAMA_MODEL in available
    except requests.RequestException:
        pass
    return {"elasticsearch": es.ping(), "ollama": ollama_ok, "model": OLLAMA_MODEL,
            "ai_enabled": AI_ENABLED, "generator": False,
            "elastic_rules": RULES_READY}


@api.get("/api/overview")
def api_overview() -> dict:
    try:
        recent = es.count(index=TELEMETRY, query={"bool": {"filter": [
            {"term": {"data_source": "uploaded"}}, {"range": {"@timestamp": {"gte": "now-15m"}}}]}})["count"]
        aero_rules = {"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}}
        alert_count = es.count(index=SECURITY_ALERTS, query=aero_rules)["count"]
        open_count = es.count(index=SECURITY_ALERTS, query={"bool": {"filter": [
            aero_rules, {"term": {"kibana.alert.workflow_status": "open"}}]}})["count"]
        high_count = es.count(index=SECURITY_ALERTS, query={"bool": {"filter": [
            aero_rules, {"range": {"kibana.alert.risk_score": {"gte": 80}}}]}})["count"]
        return {"events_15m": recent, "alerts_total": alert_count, "alerts_open": open_count,
                "high_risk": high_count, "updated_at": now()}
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.get("/api/events")
def api_events(limit: int = Query(default=50, ge=1, le=200)) -> list[dict]:
    try:
        hits = es.search(index=TELEMETRY, query={"term": {"data_source": "uploaded"}}, size=limit,
                         sort=[{"ingested_at": "desc"}, {"@timestamp": "desc"}])["hits"]["hits"]
        return [{"id": h["_id"], **h["_source"]} for h in hits]
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.post("/api/ingest")
async def api_ingest(request: Request, filename: str = Query(default="logs.jsonl")) -> dict:
    content = await request.body()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="الحد الأقصى لحجم الملف 10 ميجابايت.")
    records = parse_log_file(filename, content)
    try:
        indexed, errors = helpers.bulk(es, [{"_index": TELEMETRY, "_source": record} for record in records],
                                       raise_on_error=False, refresh="wait_for")
        if errors:
            LOG.error("Bulk import had %d indexing errors: %s", len(errors), errors[:2])
            raise HTTPException(status_code=400, detail="بعض السجلات لم تطابق الحقول المعروفة. راجع صيغة الملف.")
        return {"accepted": indexed, "alerts_created": None,
                "message": f"تم استيراد {indexed} سجل إلى Elasticsearch. قواعد Elastic Security ستفحصها خلال دقيقة؛ بعدها تظهر النتائج في Kibana → Security → Alerts."}
    except HTTPException:
        raise
    except Exception as exc:
        LOG.exception("Log import failed")
        raise HTTPException(status_code=503, detail="تعذر حفظ السجلات في Elasticsearch.") from exc


@api.get("/api/alerts")
def api_alerts(limit: int = Query(default=50, ge=1, le=200)) -> list[dict]:
    try:
        hits = es.search(index=SECURITY_ALERTS, query={"prefix": {"kibana.alert.rule.rule_id": "aerosentinel-"}}, size=limit,
                         sort=[{"@timestamp": "desc"}])["hits"]["hits"]
        alerts = []
        for hit in hits:
            alert = normalize_security_alert(hit)
            try:
                analysis = es.get(index=ALERTS, id=f"ai-{hit['_id']}")["_source"]
                alert.update(summary=analysis.get("summary", alert["summary"]),
                             recommendations=analysis.get("recommendations", ""), ai_generated=True)
            except Exception:
                pass
            alerts.append(alert)
        return alerts
    except Exception as exc:
        raise HTTPException(status_code=503, detail="قاعدة البيانات لم تجهز بعد.") from exc


@api.post("/api/alerts/{alert_id}/analyze")
def api_analyze(alert_id: str) -> dict:
    if not AI_ENABLED:
        raise HTTPException(status_code=400, detail="تحليل الذكاء الاصطناعي متوقف في الإعدادات.")
    try:
        return analyze_alert(alert_id)
    except Exception as exc:
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(status_code=404, detail="التنبيه غير موجود.") from exc


def main() -> None:
    global RULES_READY
    LOG.info("Waiting for Elasticsearch at %s", ES_URL)
    while True:
        try:
            if es.ping():
                break
        except Exception as exc:  # startup retry
            LOG.info("Elasticsearch is starting: %s", exc)
        time.sleep(5)
    setup_indices()
    RULES_READY = provision_elastic_rules()
    threading.Thread(target=lambda: uvicorn.run(api, host="0.0.0.0", port=8000, log_level="warning"), daemon=True).start()
    LOG.info("Ready. There is no telemetry simulator; Elastic Security evaluates uploaded logs.")
    while True:
        try:
            ai_reports()
        except Exception:
            LOG.exception("Processing cycle failed; will retry")
        time.sleep(AI_INTERVAL)


if __name__ == "__main__":
    main()

