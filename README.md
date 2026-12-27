# JSON String Escape Audit

Validate a JSON document and inspect each string literal for escape sequences and decoded control code points. Reports source line/column using CRLF, LF, or CR line endings, plus raw string spelling; malformed JSON reports parser location. Input is read only.

```powershell
python json_string_escape_audit.py data.json
```

Requires Python 3.10+ and uses only the standard library. Exit status is 0 for valid JSON, 1 for malformed JSON, and 2 for input errors.

Run tests with `python -m unittest discover -s tests -v`.
