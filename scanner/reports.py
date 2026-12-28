"""CSV report. The HTML report is templates/report.html."""
import csv
import io

COLUMNS = ["scan_id", "scan_status", "check_id", "title", "resource", "auth_context", "status",
           "severity", "evidence", "explanation", "rationale", "remediation"]


def safe_cell(value):
    """Stop spreadsheets from running a cell as a formula."""
    text = str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def make_csv(scan):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(COLUMNS)
    for result in scan["results"]:
        row = {"scan_id": scan["scan_id"], "scan_status": scan["status"], **result}
        writer.writerow([safe_cell(row.get(column, "")) for column in COLUMNS])
    return output.getvalue()
