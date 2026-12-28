# Web Assessor

A small Flask app that runs eight security checks (WEB-001 to WEB-008) against an authorized local target and reports the evidence. Setup steps are in [SUBMISSION.md](SUBMISSION.md).

| File | Job |
|---|---|
| `app.py` | Web pages, JSON API, background scans |
| `scanner/config.py` | All settings and their validation |
| `scanner/client.py` | HTTP client: timeouts, redirects, origin check |
| `scanner/checks.py` | The eight checks |
| `scanner/engine.py` | Login, running checks, final scan status |
| `scanner/reports.py` | CSV report (HTML is in `templates/`) |

**Scan status:** `completed` = every check has a conclusion (failed checks included). `partial` = some are inconclusive or error. `failed` = none has a conclusion.

## JSON API

- `POST /api/scans` starts a scan. Send any settings from `scanner/config.py` as JSON; the rest use defaults. Returns `202` with `scan_id`.
- `GET /api/scans/{scan_id}` returns `scan_id`, `status` (`running`, then `completed`, `partial` or `failed`), `target`, `mode` and `results`. Failed checks also have `severity` and `rationale`.

## Engineering note

**Decision: which framing header wins?** The brief accepts a CSP `frame-ancestors` restriction or `X-Frame-Options`. What if a page sends `frame-ancestors *` (allow everyone) and `X-Frame-Options: DENY`?

- **Expected:** a simple "either header is fine" rule would pass this page. The CSP specification says `frame-ancestors` overrides `X-Frame-Options`, so I expected a browser to allow framing.
- **Observed:** headless Chrome framed the page. It blocked the same page with only `X-Frame-Options: DENY`. It also framed a page with only a `Content-Security-Policy-Report-Only` header.
- **Decided:** if an enforced `frame-ancestors` exists, only that is judged. `X-Frame-Options` is used only when it is missing. Report-only policies do not count.
- **Rerun the test:** `python -m unittest tests.test_checks.PublicCheckTests.test_open_csp_overrides_x_frame_options`
- **Rerun the browser experiment:** `python experiments/browser_framing.py "path/to/chrome"`
- **Sources:** [CSP Level 3, relation to X-Frame-Options](https://www.w3.org/TR/CSP3/#frame-ancestors-and-frame-options), [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)

**Limitation.** The scanner recognises protected data by a JSON field name, such as `admin_record`. If a page returns the same data as HTML, the result is inconclusive, not a guess. I would add a configurable text marker next.

**Concurrent scans.** Up to four scans run at once in a thread pool and others wait. Each scan has its own clients, cookies and results, so sessions never mix. Scans live in memory, so for production I would use a database and a job queue.

**Adding a check.** Write one function in `checks.py` that returns status, evidence and explanation, then add it to the `CHECKS` list. The API and both reports pick it up automatically.
