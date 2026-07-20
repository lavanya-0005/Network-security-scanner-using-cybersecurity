#!/usr/bin/env python3
"""
NetScan UI — Flask Backend v3.0
Streams all 13 scanner modules in real-time via Server-Sent Events (SSE).

Routes:
  GET  /                         → Main UI
  POST /api/scan/start           → Start a scan, returns scan_id
  GET  /api/scan/stream/<id>     → SSE stream of live scan events
  GET  /api/scan/result/<id>     → Full JSON result
  GET  /api/scan/suppress/<id>   → Add finding to suppression list
  GET  /api/report/<id>/<fmt>    → Download report (json|html|cef|snort|ansible|remediation)
  GET  /api/scans                → List of past scan IDs
  DELETE /api/scan/<id>          → Delete a scan result
"""

import json
import queue
import threading
import time
import os
import sys
from datetime import datetime
from collections import defaultdict
from flask import (Flask, render_template, request, Response,
                   jsonify, send_file)

# ── Import scanner modules ────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))
try:
    from network_scanner import (
        HostDiscovery, PortScanner, VulnerabilityChecker,
        SSLAuditor, DNSEnumerator, HTTPScanner, RiskScorer,
        ReportGenerator, BehavioralAnalyzer, AuthenticatedScanner,
        SegmentationVerifier, ComplianceChecker, ContinuousMonitor,
        COMMON_PORTS, RISK_SCORE, VERSION
    )
    SCANNER_OK = True
except ImportError as e:
    SCANNER_OK = False
    SCANNER_ERR = str(e)

app = Flask(__name__)
app.secret_key = "netscan-flask-v3"

# ── In-memory stores ──────────────────────────────────────────────────────────
scan_queues:  dict[str, queue.Queue] = {}
scan_results: dict[str, dict]        = {}
scan_history: list[str]              = []   # ordered list of scan_ids


# ═══════════════════════════════════════════════════════════════════════════════
# ROUTES
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    return render_template("index.html", version=VERSION if SCANNER_OK else "N/A")


@app.route("/api/status")
def status():
    return jsonify({
        "scanner_ok": SCANNER_OK,
        "version":    VERSION if SCANNER_OK else None,
        "error":      SCANNER_ERR if not SCANNER_OK else None,
        "scans":      len(scan_results),
    })


@app.route("/api/scans")
def list_scans():
    scans = []
    for sid in reversed(scan_history[-20:]):
        r = scan_results.get(sid, {})
        scans.append({
            "id":         sid,
            "target":     r.get("target", ""),
            "scan_time":  r.get("scan_time", ""),
            "status":     r.get("status", "unknown"),
            "risk_level": r.get("risk_score", {}).get("level", "—"),
            "risk_score": r.get("risk_score", {}).get("score", 0),
            "vuln_count": len(r.get("vulnerabilities", [])),
        })
    return jsonify(scans)


@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    if not SCANNER_OK:
        return jsonify({"error": f"Scanner not available: {SCANNER_ERR}"}), 500

    data     = request.get_json(force=True)
    target   = data.get("target", "").strip()
    ports    = data.get("ports", "21,22,23,25,80,443,3306,3389,5432,6379,8080,8443,9200,27017")
    modules  = data.get("modules", ["ports"])
    threads  = int(data.get("threads", 100))
    comply   = data.get("compliance", None)
    segments = data.get("segments", None)

    if not target:
        return jsonify({"error": "Target is required"}), 400

    scan_id = f"scan_{int(time.time()*1000)}"
    q       = queue.Queue()
    scan_queues[scan_id]  = q
    scan_results[scan_id] = {
        "id":              scan_id,
        "target":          target,
        "scan_time":       datetime.now().isoformat(),
        "scanner_version": VERSION,
        "status":          "running",
        "modules":         modules,
        "live_hosts":      [],
        "port_scans":      [],
        "ssl_audits":      [],
        "dns_enum":        {},
        "http_scans":      [],
        "vulnerabilities": [],
        "behavioral":      [],
        "compliance":      {},
        "segmentation":    {},
        "risk_score":      {},
    }
    scan_history.append(scan_id)

    t = threading.Thread(
        target=_run_scan,
        args=(scan_id, target, ports, modules, threads, comply, segments),
        daemon=True,
    )
    t.start()
    return jsonify({"scan_id": scan_id})


@app.route("/api/scan/stream/<scan_id>")
def stream(scan_id):
    """SSE endpoint — pushes structured events to the browser as they happen."""
    def generate():
        q = scan_queues.get(scan_id)
        if not q:
            yield f"data: {json.dumps({'type':'error','msg':'Scan not found'})}\n\n"
            return
        while True:
            try:
                msg = q.get(timeout=30)
                yield f"data: {json.dumps(msg, default=str)}\n\n"
                if msg.get("type") == "done":
                    break
            except queue.Empty:
                yield f"data: {json.dumps({'type':'ping'})}\n\n"

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.route("/api/scan/result/<scan_id>")
def get_result(scan_id):
    r = scan_results.get(scan_id)
    if not r:
        return jsonify({"error": "Not found"}), 404
    return jsonify(r)


@app.route("/api/scan/suppress/<scan_id>", methods=["POST"])
def suppress_finding(scan_id):
    """Add a finding's suppression key to the persistent suppression list."""
    data = request.get_json(force=True)
    key  = data.get("key", "")
    if not key:
        return jsonify({"error": "key required"}), 400
    checker = VulnerabilityChecker()
    checker.save_suppression(key)
    return jsonify({"suppressed": key})


@app.route("/api/report/<scan_id>/<fmt>")
def download_report(scan_id, fmt):
    print('scan results', scan_results )
    r = scan_results.get(scan_id)
    if not r:
        return jsonify({"error": "Not found"}), 404

    reporter = ReportGenerator()
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")

    # reporter.results 

    fmt_map = {
        "json":        (reporter.to_json,            f"tmp/scan_{ts}.json",            "application/json"),
        "html":        (reporter.to_html,             f"tmp/scan_{ts}.html",            "text/html"),
        "cef":         (reporter.to_siem_cef,         f"tmp/scan_{ts}.cef",             "text/plain"),
        "snort":       (reporter.to_snort_rules,      f"tmp/scan_{ts}.rules",           "text/plain"),
        "ansible":     (reporter.to_ansible_playbook, f"tmp/scan_{ts}_remediate.yml",   "text/plain"),
        "remediation": (reporter.remediation_report,  f"tmp/scan_{ts}_remediation.txt", "text/plain"),
    }

    if fmt not in fmt_map:
        return jsonify({"error": f"Unknown format: {fmt}"}), 400

    fn_gen, filepath, mimetype = fmt_map[fmt]
    try:
        fn_gen(r, filepath)
        return send_file(filepath, mimetype=mimetype,
                         as_attachment=True,
                         download_name=os.path.basename(filepath))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/<scan_id>", methods=["DELETE"])
def delete_scan(scan_id):
    scan_results.pop(scan_id, None)
    scan_queues.pop(scan_id, None)
    if scan_id in scan_history:
        scan_history.remove(scan_id)
    return jsonify({"deleted": scan_id})


# ═══════════════════════════════════════════════════════════════════════════════
# BACKGROUND SCAN RUNNER
# ═══════════════════════════════════════════════════════════════════════════════

def _push(scan_id: str, type_: str, **kw):
    q = scan_queues.get(scan_id)
    if q:
        q.put({"type": type_, "ts": datetime.now().strftime("%H:%M:%S"), **kw})


def _log(scan_id: str, level: str, msg: str):
    _push(scan_id, "log", level=level, msg=msg)


def _parse_ports(spec: str) -> list:
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            s, e = part.split("-", 1)
            ports.extend(range(int(s), int(e) + 1))
        elif part.isdigit():
            ports.append(int(part))
    return list(set(ports))


def _run_scan(scan_id, target, ports_spec, modules, threads, comply, segments):
    res = scan_results[scan_id]

    try:
        import ipaddress

        # ── Phase 1: Host Discovery ────────────────────────────────────────────
        _push(scan_id, "phase", phase=1, name="Host Discovery")
        _log(scan_id, "info", f"Starting host discovery on {target}")

        disc = HostDiscovery(timeout=1)
        try:
            ipaddress.ip_network(target, strict=False)
            is_net = "/" in target
        except ValueError:
            is_net = False

        if is_net:
            live = disc.scan_network(target)
        else:
            alive = disc.is_alive(target)
            live  = [target] if alive else []
            _log(scan_id, "ok" if alive else "warn",
                 f"Host {target} is {'UP' if alive else 'DOWN'}")

        res["live_hosts"] = live
        _push(scan_id, "hosts", hosts=live, count=len(live))
        _log(scan_id, "info", f"{len(live)} live host(s) found")

        if not live:
            _push(scan_id, "done", result=res)
            return

        ports_list = _parse_ports(ports_spec)

        # ── Phase 2: Port Scanning + CVE Check ────────────────────────────────
        if "ports" in modules:
            _push(scan_id, "phase", phase=2, name="Port & Service Scanning")
            scanner  = PortScanner(threads=threads)
            vuln_chk = VulnerabilityChecker()

            for host in live:
                _log(scan_id, "info", f"Scanning {host} — {len(ports_list)} ports")
                scan = scanner.scan_host(host, ports_list)
                res["port_scans"].append(scan)
                _push(scan_id, "portscan", host=host, ports=scan["ports"])

                for p in scan["ports"]:
                    _log(scan_id, "ok",
                         f"{host}:{p['port']}/tcp  {p['service']}  {p.get('version','')}")

                vulns = vuln_chk.check_all(scan)
                res["vulnerabilities"].extend(vulns)
                for v in vulns:
                    _log(scan_id, "vuln",
                         f"[{v['severity']}][{v.get('confidence',1)*100:.0f}%] "
                         f"{v['host']}:{v.get('port','?')} {v.get('cve','N/A')} — {v['desc'][:60]}")
                    _push(scan_id, "vuln", vuln=v)

        # ── Phase 3: SSL/TLS Audit ─────────────────────────────────────────────
        if "ssl" in modules:
            _push(scan_id, "phase", phase=3, name="SSL/TLS Audit")
            auditor = SSLAuditor()
            for scan in res["port_scans"]:
                host = scan["host"]
                for p in scan["ports"]:
                    if p["service"] in ("HTTPS","HTTPS-Alt") or p["port"] == 443:
                        _log(scan_id, "info", f"SSL/TLS audit: {host}:{p['port']}")
                        audit = auditor.audit(host, p["port"])
                        res["ssl_audits"].append(audit)
                        _push(scan_id, "ssl", host=host, audit=audit)
                        for issue in audit["issues"]:
                            sev, desc, category, patch = issue
                            v = {"host": host, "port": p["port"], "service": "SSL/TLS",
                                 "severity": sev, "cve": "N/A", "desc": desc,
                                 "patch": patch, "confidence": 1.0, "category": category}
                            res["vulnerabilities"].append(v)
                            _log(scan_id, "vuln", f"[{sev}] {desc}")
                            _push(scan_id, "vuln", vuln=v)

        # ── Phase 4: DNS Enumeration ───────────────────────────────────────────
        if "dns" in modules:
            _push(scan_id, "phase", phase=4, name="DNS Enumeration")
            import socket as _socket
            domain = target.split("/")[0]
            try:
                ipaddress.ip_address(domain)
                domain = _socket.getfqdn(domain)
            except ValueError:
                pass
            _log(scan_id, "info", f"DNS enumeration: {domain}")
            dns_r = DNSEnumerator().enumerate(domain)
            res["dns_enum"] = dns_r
            _push(scan_id, "dns", data=dns_r)
            for issue in dns_r.get("issues", []):
                sev, desc, category, patch = issue
                v = {"host": domain, "port": 53, "service": "DNS",
                     "severity": sev, "cve": "N/A", "desc": desc,
                     "patch": patch, "confidence": 1.0, "category": category}
                res["vulnerabilities"].append(v)
                _log(scan_id, "vuln", f"[{sev}] {desc}")
                _push(scan_id, "vuln", vuln=v)

        # ── Phase 5: HTTP Security Scan ────────────────────────────────────────
        if "http" in modules:
            _push(scan_id, "phase", phase=5, name="HTTP Security Scan")
            http_sc = HTTPScanner()
            for scan in res["port_scans"]:
                host = scan["host"]
                for p in scan["ports"]:
                    if p["service"] in ("HTTP","HTTP-Alt","HTTPS","HTTPS-Alt"):
                        scheme = "https" if "HTTPS" in p["service"] else "http"
                        url    = f"{scheme}://{host}:{p['port']}"
                        _log(scan_id, "info", f"HTTP scan: {url}")
                        hr = http_sc.scan(url)
                        res["http_scans"].append(hr)
                        _push(scan_id, "http", url=url, data=hr)
                        for issue in hr.get("issues", []):
                            sev, desc, category, patch = issue
                            v = {"host": host, "port": p["port"], "service": p["service"],
                                 "severity": sev, "cve": "N/A", "desc": desc,
                                 "patch": patch, "confidence": 1.0, "category": category}
                            res["vulnerabilities"].append(v)
                            _push(scan_id, "vuln", vuln=v)

        # ── Phase 6: Behavioral Analytics ─────────────────────────────────────
        _push(scan_id, "phase", phase=6, name="Behavioral Analytics")
        behavioral = BehavioralAnalyzer().analyze(res["port_scans"])
        res["behavioral"] = behavioral
        res["vulnerabilities"].extend(behavioral)
        for f in behavioral:
            _log(scan_id, "warn", f"[Behavioral] {f['desc'][:70]}")
            _push(scan_id, "vuln", vuln=f)

        # ── Phase 7: Authenticated Scanning ───────────────────────────────────
        if "auth" in modules:
            _push(scan_id, "phase", phase=7, name="Authenticated Scanning")
            auth_sc = AuthenticatedScanner()
            for scan in res["port_scans"]:
                auth_findings = auth_sc.scan_host(scan)
                res["vulnerabilities"].extend(auth_findings)
                for f in auth_findings:
                    _log(scan_id, "vuln", f"[CRIT] Default credential: {f['desc'][:60]}")
                    _push(scan_id, "vuln", vuln=f)

        # ── Phase 8: Network Segmentation ─────────────────────────────────────
        if segments:
            _push(scan_id, "phase", phase=8, name="Segmentation Verification")
            seg_r = SegmentationVerifier().verify(segments.split(","))
            res["segmentation"] = seg_r
            res["vulnerabilities"].extend(seg_r.get("violations", []))
            _log(scan_id, "info",
                 f"Segmentation: {seg_r['checks_run']} probes, "
                 f"{len(seg_r['violations'])} violation(s)")
            for v in seg_r.get("violations", []):
                _push(scan_id, "vuln", vuln=v)

        # ── Phase 9: Compliance Checks ─────────────────────────────────────────
        if comply:
            _push(scan_id, "phase", phase=9, name=f"Compliance ({comply.upper()})")
            checker = ComplianceChecker()
            compliance_r = checker.check(res, framework=comply)
            res["compliance"] = compliance_r
            _push(scan_id, "compliance", data=compliance_r)
            summary = compliance_r.get("_summary", {})
            _log(scan_id, "info",
                 f"Compliance {comply}: {summary.get('passed',0)}/{summary.get('total_controls',0)} "
                 f"controls passed ({summary.get('pass_rate','N/A')})")

        # ── Phase 10: Risk Scoring ─────────────────────────────────────────────
        _push(scan_id, "phase", phase=10, name="Risk Scoring")
        res["risk_score"] = RiskScorer().score(res["vulnerabilities"])
        res["status"]     = "complete"
        _push(scan_id, "score", score=res["risk_score"])
        _log(scan_id, "ok",
             f"Scan complete — Risk: {res['risk_score']['score']} "
             f"[{res['risk_score']['level']}]")

        _push(scan_id, "done", result=res)

    except Exception as e:
        import traceback
        _log(scan_id, "error", f"Scan error: {e}")
        _log(scan_id, "error", traceback.format_exc()[:300])
        res["status"] = "error"
        _push(scan_id, "done", result=res, error=str(e))


# ═══════════════════════════════════════════════════════════════════════════════
# ENTRY
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--debug", action="store_true")
    a = p.parse_args()
    print(f"\n  NetScan UI  — http://{a.host}:{a.port}")
    print(f"  Scanner: {'OK v' + VERSION if SCANNER_OK else 'ERROR — ' + SCANNER_ERR}\n")
    app.run(host=a.host, port=a.port, debug=a.debug, threaded=True)
