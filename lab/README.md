# SecOps Solution | Assessment Lab

Local test application for the Backend Engineering Challenge. All records and accounts are synthetic.

## Start

Requires Python 3.10 or newer. No additional packages are required.

    python3 lab.py

The lab listens on http://127.0.0.1:8081. Stop it with Ctrl+C. To run the secure configuration instead

    python3 lab.py --variant secure --port 8082

## Authentication contract

POST /login with application/x-www-form-urlencoded username and password. A successful login returns JSON authenticated=true and sets the lab_session cookie. Invalid credentials return HTTP 200 with authenticated=false. GET /whoami returns JSON role (analyst or admin) when authenticated and HTTP 401 otherwise.

Test accounts

- Analyst: analyst / analyst-lab
- Administrator: admin / admin-lab

## Resources

- /catalog is a public HTML page.
- /private/profile requires authentication and contains synthetic sensitive data.
- /admin contains a synthetic administrator-only record.
- /diagnostics simulates a server error. The mixed configuration may expose a debug_trace field. A generic error field is safe for this check.

The default mixed configuration contains intentional weaknesses. The secure configuration provides negative cases. Use separate sessions for each role. The lab uses HTTP locally, so HTTPS-only checks are outside the required scope.

## Scope

Run the scanner only against the supplied loopback lab. Do not expose the lab on a network or scan third-party sites. The lab is intended for local assessment use only.

## Confidentiality and scope

This lab and the challenge materials are confidential recruitment materials. Do not publish or redistribute the lab, source code, reports or recordings. Submit privately using the instructions in the candidate brief.

Design reusable checks with configurable resources and authentication. During the challenge, run tests only against this local lab. Other websites require explicit authorization and are outside the challenge testing scope.
