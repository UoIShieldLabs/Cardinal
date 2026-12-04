"""Inspector feed -- serves the request→SQL→output trace to the drawer pane.

GET /monitor/events?offset=N  -> {"events": [...], "offset": <new byte offset>}
Clients poll with the last offset they received; the pane streams new flow
records as requests happen, like DevTools' network panel.
"""
import json
import os

from flask import Blueprint, jsonify, request

from ..trace import TRACE_FILE

bp = Blueprint("monitor", __name__)


@bp.route("/monitor/events")
def events():
    try:
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        offset = 0

    # ?tail=1 -> don't return history, just the current end offset. The pane uses
    # this to start (and to "clear") from NOW instead of replaying the whole file.
    if request.args.get("tail"):
        try:
            return jsonify(events=[], offset=os.path.getsize(TRACE_FILE))
        except FileNotFoundError:
            return jsonify(events=[], offset=0)

    events = []
    new_offset = offset
    try:
        size = os.path.getsize(TRACE_FILE)
        if offset > size:          # file was truncated/rotated -> start over
            offset = 0
        with open(TRACE_FILE, "r") as fh:
            fh.seek(offset)
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    pass
            new_offset = fh.tell()
    except FileNotFoundError:
        new_offset = 0

    return jsonify(events=events, offset=new_offset)
