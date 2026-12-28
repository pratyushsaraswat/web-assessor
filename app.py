"""Web pages and JSON API. Start with: python app.py"""
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields

from flask import Flask, Response, abort, redirect, render_template, request, url_for

from scanner.config import Config
from scanner.engine import run_scan
from scanner.reports import make_csv

app = Flask(__name__)
scans = {}  # in memory: scans disappear when the app stops
workers = ThreadPoolExecutor(max_workers=4)  # at most 4 scans at once


def start_scan(settings):
    """Validate settings and start a scan in the background."""
    config = Config(**settings)
    scan = {"scan_id": uuid.uuid4().hex, "target": config.origin, "mode": config.mode,
            "status": "running", "results": []}  # no passwords stored here
    scans[scan["scan_id"]] = scan
    workers.submit(work, scan, config)
    return scan


def work(scan, config):
    try:
        scan["status"] = run_scan(config, scan["results"])
    except Exception as error:
        app.logger.error("Scan %s stopped: %s", scan["scan_id"], type(error).__name__)
        scan["status"] = "failed"


def find_scan(scan_id):
    return scans.get(scan_id) or abort(404)


def find_finished_scan(scan_id):
    scan = find_scan(scan_id)
    if scan["status"] == "running":
        abort(409, "The scan is still running.")
    return scan


def show_form(error="", code=200):
    return render_template("index.html", fields=fields(Config), scans=scans.values(), error=error), code


@app.get("/")
def index():
    return show_form()


@app.post("/scans")
def create_scan():
    try:
        scan = start_scan(request.form.to_dict())
    except (TypeError, ValueError) as error:  # TypeError = unknown setting
        return show_form(str(error), 400)
    return redirect(url_for("view_scan", scan_id=scan["scan_id"]))


@app.get("/scans/<scan_id>")
def view_scan(scan_id):
    return render_template("scan.html", scan=find_scan(scan_id))


@app.get("/scans/<scan_id>/report.html")
def html_report(scan_id):
    return download(render_template("report.html", scan=find_finished_scan(scan_id)), "text/html", "html")


@app.get("/scans/<scan_id>/report.csv")
def csv_report(scan_id):
    return download(make_csv(find_finished_scan(scan_id)), "text/csv", "csv")


def download(content, content_type, extension):
    return Response(content, mimetype=content_type, headers={
        "Content-Disposition": f"attachment; filename=scan-report.{extension}"})


@app.post("/api/scans")
def api_create_scan():
    settings = request.get_json()
    if not isinstance(settings, dict):
        return {"error": "Send a JSON object"}, 400
    try:
        scan = start_scan(settings)
    except (TypeError, ValueError) as error:
        return {"error": str(error)}, 400
    return {"scan_id": scan["scan_id"], "status": scan["status"]}, 202


@app.get("/api/scans/<scan_id>")
def api_get_scan(scan_id):
    scan = scans.get(scan_id)
    return scan if scan else ({"error": "Scan not found"}, 404)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
