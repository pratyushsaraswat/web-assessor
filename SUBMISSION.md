# Submission

Tested with **Python 3.12.6** on Windows 11. Needs Python 3.10 or newer. On macOS or Linux, use `python3` if `python` is not found.

Run every command from this folder.

## 1. Install

```
python -m venv .venv
.venv\Scripts\activate            (Windows)
source .venv/bin/activate         (macOS or Linux)
python -m pip install -r requirements.txt
```

## 2. Run the tests

The tests start their own copy of the lab on free ports.

```
python -m unittest -v
```

## 3. Start the lab and the app

Use three terminals. Activate `.venv` in the third one.

```
python lab/lab.py
python lab/lab.py --variant secure --port 8082
python app.py
```

## 4. Assess the lab

1. Open http://127.0.0.1:5000
2. Enter the lab passwords: `analyst-lab` for the analyst and `admin-lab` for the admin.
3. Click **Start scan**. The page refreshes until the scan ends.

Expected on port 8081: scan `completed`, with WEB-003, 006, 007 and 008 failing. On port 8082, all eight pass. If you change the lab's paths or fields, change the same settings in the form.

## 5. Get the reports and JSON

Use the links on the result page, or these addresses:

```
http://127.0.0.1:5000/scans/SCAN_ID/report.html
http://127.0.0.1:5000/scans/SCAN_ID/report.csv
http://127.0.0.1:5000/api/scans/SCAN_ID
```

To start a scan through the API, save this as `scan.json`:

```
{"origin": "http://127.0.0.1:8081", "analyst_password": "analyst-lab", "admin_password": "admin-lab"}
```

```
curl -X POST http://127.0.0.1:5000/api/scans -H "Content-Type: application/json" -d @scan.json
```

In Windows PowerShell, type `curl.exe` instead of `curl`, and put quotes around `"@scan.json"`.

Example reports are in `examples/`: the default lab (`mixed`), the secure lab (`secure`), and a scan with a wrong analyst password (`partial`).

## Known limitations

- Only loopback targets are accepted, as the brief requires (`ALLOWED_HOSTS` in `scanner/config.py`).
- Scans are kept in memory and disappear when the app stops.
- The app has no login of its own. Keep it on your own machine.
- Protected data is recognised by JSON field name. Other formats give an inconclusive result.
- The timeout applies to connecting and to each wait for data, not to the whole scan.
- Login is a simple form. MFA, SSO and CSRF tokens in login forms are not supported.
