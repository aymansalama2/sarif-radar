# SARIF Radar

Local SARIF report summarizer for security pipelines. It groups findings by rule and severity and emits a Markdown report that is easy to attach to an engineering ticket.

## Run

~~~powershell
python -m unittest discover -s .
python sarif_radar.py report.sarif --markdown report.md
~~~

The parser accepts SARIF 2.x JSON and uses result-level security-severity metadata when present. It does not upload results or call a code-scanning API.

## License

MIT
