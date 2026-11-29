# crseval: OWASP CRS in Coraza, for side-by-side runs

Reads requests as JSON lines on stdin (`method`, `uri`, `headers`, `body` base64) and prints one verdict
per line (`blocked`, matched CRS rule IDs). The argument is the paranoia level (1 to 4).

    cd benchmarks/crseval && go mod tidy && go build -o crseval .
    python benchmarks/compare_crs.py --csic ... --seclists ... --crseval benchmarks/crseval/crseval

Needs Go 1.25+. The numbers in REAL_WORLD.md were made with Coraza v3.8.1 and coraza-coreruleset v4.25.0.
