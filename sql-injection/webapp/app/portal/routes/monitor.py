"""Inspector feeds + standalone Inspector page.

GET /monitor/events?offset=N  -> {"events": [...], "offset": <new byte offset>}
    App-side trace: one request→SQL→output flow record per request, read from
    TRACE_FILE (/shared/trace.jsonl). Clients poll with the last offset they
    received; the pane streams new flow records as requests happen.

GET /monitor/waf?offset=N      -> {"events": [...], "offset": <new byte offset>}
    WAF-side activity, read from the Coraza audit log (/shared/waf_audit.log,
    JSONL). This is the ONLY record of a request the WAF blocked at the proxy --
    such a request never reaches the app, so it has no /monitor/events trace.
    Each audit record is normalized to a compact event ({kind:"waf", verdict,
    rule_ids, ...}). Infrastructure-only detections (e.g. the host-header rule
    920350 that fires on nearly every request) are dropped so the feed shows
    real attacks, not noise; a blocked request is always surfaced.

GET /inspector                 -> the standalone, full-page Inspector console.
    Same feed as the drawer, but in its own page/tab so it survives the WAF's
    403 block page (which replaces the app page, and with it the embedded drawer).

Both feeds use byte-offset tailing so the pane can merge them on one timeline.
"""
import json
import os
import re
import time
from urllib.parse import unquote

from flask import Blueprint, jsonify, render_template, request

from ..trace import TRACE_FILE

bp = Blueprint("monitor", __name__)

# Coraza writes its audit log here (SecAuditLog in proxy/etc/coraza/mode-*.conf);
# both the enforcing (:80) and detection (:8080) listeners append to this one file.
WAF_AUDIT_LOG = os.environ.get("WAF_AUDIT_LOG", "/shared/waf_audit.log")

# CRS rule-id families that denote an actual application attack (vs. protocol /
# anomaly-scoring / host-header housekeeping). A flagged (not blocked) record is
# only surfaced if it carries one of these; blocks are always surfaced.
_ATTACK_RULE_PREFIXES = (
    "930", "931", "932", "933", "934",   # LFI / RFI / RCE / PHP / generic
    "941",                               # XSS
    "942",                               # SQLi
    "943", "944",                        # session fixation / Java
)
_RULE_ID_RE = re.compile(r'id "(\d+)"')
_MSG_RE = re.compile(r'\[msg "([^"]*)"\]')


def _tail_json(path, offset):
    """Tail a JSONL file from byte `offset`.

    Returns (objects, new_offset). Mirrors the original events() loop so the two
    feeds share identical rotation/robustness behaviour: reset to 0 if the file
    was truncated/rotated, skip blank/unparseable lines, empty on missing file.
    """
    objs = []
    new_offset = offset
    try:
        size = os.path.getsize(path)
        if offset > size:          # file was truncated/rotated -> start over
            offset = 0
        with open(path, "r") as fh:
            fh.seek(offset)
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    objs.append(json.loads(line))
                except Exception:
                    pass
            new_offset = fh.tell()
    except FileNotFoundError:
        new_offset = 0
    except OSError:
        # e.g. the audit log exists but isn't readable yet -- keep the position
        # and let the next poll retry rather than 500 the feed.
        new_offset = offset
    return objs, new_offset


def _offset_arg():
    try:
        return int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return 0


@bp.route("/monitor/events")
def events():
    """App-side request→SQL→output trace feed."""
    objs, new_offset = _tail_json(TRACE_FILE, _offset_arg())
    return jsonify(events=objs, offset=new_offset)


def _is_attack(rule_ids):
    return any(rid[:3] in _ATTACK_RULE_PREFIXES for rid in rule_ids)


def _normalize_waf(obj):
    """Coraza audit record -> compact Inspector event, or None to drop it.

    Field names line up with the app-trace event (ts/method/path/client/status)
    so the pane renders both on one timeline. `ts` is epoch ms to match the
    trace's round(time.time()*1000).
    """
    t = obj.get("transaction", {}) or {}
    req = t.get("request", {}) or {}
    producer = t.get("producer", {}) or {}
    messages = obj.get("messages", []) or []

    rule_ids, rule_msg = [], None
    for m in messages:
        em = m.get("error_message") or ""
        for rid in _RULE_ID_RE.findall(em):
            if rid not in rule_ids:          # dedup, preserve order
                rule_ids.append(rid)
        if rule_msg is None:
            mm = _MSG_RE.search(em)
            if mm:
                rule_msg = mm.group(1)

    interrupted = bool(t.get("is_interrupted"))
    # Drop infrastructure-only detections (host-header, anomaly housekeeping);
    # always keep anything the WAF actually blocked.
    if not interrupted and not _is_attack(rule_ids):
        return None

    # timestamp -> epoch ms (unix_timestamp is nanoseconds; fall back to the
    # "YYYY/MM/DD HH:MM:SS" string, interpreted in the server's local time).
    ts = None
    uts = t.get("unix_timestamp")
    if isinstance(uts, (int, float)) and uts > 0:
        ts = int(uts // 1_000_000)
    if ts is None:
        try:
            ts = int(time.mktime(time.strptime(t.get("timestamp", ""),
                                               "%Y/%m/%d %H:%M:%S")) * 1000)
        except Exception:
            ts = None

    uri = req.get("uri") or ""
    try:
        path = unquote(uri)
    except Exception:
        path = uri

    return {
        "kind": "waf",
        "ts": ts,
        "method": req.get("method") or "",
        "path": path,
        "raw_uri": uri,
        "client": t.get("client_ip"),
        "engine": producer.get("rule_engine") or "",      # "On" | "DetectionOnly"
        "interrupted": interrupted,
        "verdict": "blocked" if interrupted else "flagged",
        "status": 403 if interrupted else 200,             # display only (dot colour)
        "rule_ids": rule_ids,
        "rule_msg": rule_msg,
    }


@bp.route("/monitor/waf")
def waf():
    """WAF-side feed: blocks (always) + attack detections, from the audit log."""
    objs, new_offset = _tail_json(WAF_AUDIT_LOG, _offset_arg())
    out = []
    for o in objs:
        ev = _normalize_waf(o)
        if ev is not None:
            out.append(ev)
    return jsonify(events=out, offset=new_offset)


@bp.route("/inspector")
def inspector():
    """Standalone full-page Inspector console (survives the WAF 403 block page)."""
    return render_template("inspector.html")
