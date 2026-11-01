# Python language profile

Use this profile with the generic core. It does not weaken evidence, coverage,
reachability, checkpoint, or authorization gates.

## Identity

- Language short code: `python` (aliases: `py`, `python语言`)
- Engine: `PYTHON_SAST` (worker-v1, port 18090)
- Signature dialect: `python-logical-v1`
- Logical id prefix: `python:` (`python:相对路径#函数名` / `python:相对路径#类.方法`,
  模块顶层语句为 `python:相对路径#file-scope`)
- Supplement fence: `python` (HitDefect / 补码 Markdown 围栏必须用此标签，禁止默认 `java`)
- Do **not** route Python-adjacent tooling (requirements lint, setup scripts)
  through this profile unless they are part of the audited application source.

## Detection

1. Inventory `.py` files; manifests `requirements*.txt`, `pyproject.toml`,
   `setup.py`, `Pipfile`. Skip `venv/`, `.venv/`, `site-packages/`, `__pycache__`.
2. Framework signals (worker `project.framework`): `FLASK` / `DJANGO` / `FASTAPI` /
   `STARLETTE` / `UNKNOWN`.
3. Entry points: Flask `@app.route` / Blueprint, FastAPI `@app.get`-family /
   `APIRouter`, Django view functions taking `request`, `sys.argv` entry scripts,
   Celery tasks (not routed by the worker; treat as internal entries).

## Frameworks and sinks

Treat these as first-party sinks unless a sanitizer is on the same value path:

| Class | Typical sinks | Sanitizers |
|---|---|---|
| SQL | raw `cursor.execute` / `conn.execute` with `%`/`format`/f-string concat, `sqlalchemy.text()` concat | parameter tuples `execute(sql, (p,))`, bound params `:name`, ORM filter expressions |
| Command | `os.system`, `os.popen`, `subprocess.*` with `shell=True` or tainted argv | argv list form + `shlex.quote`, host/flag allow-lists |
| Code exec | `eval`, `exec`, `compile`, `__import__` on tainted input | `json.loads`, `ast.literal_eval`, explicit dispatch tables |
| Path | `open`, `os.path.join`, `os.remove`, `shutil.*`, `send_file` with tainted path | `os.path.basename`, `werkzeug secure_filename`, realpath prefix check |
| Deser | `pickle.loads/load`, `shelve.open`, `yaml.load` without `SafeLoader` | JSON, `yaml.safe_load`, signed envelopes |
| SSRF/XXE | `requests.*`, `urllib.request.urlopen`, `httpx.*`; `xml.etree/lxml/minidom` parsing tainted XML | scheme/host allow-lists, `defusedxml`, disabled DTD |
| XSS | `Markup(...)`, `render_template_string`, `mark_safe`, Jinja `\|safe` | template autoescape kept, `html.escape`, `markupsafe.escape` |

## Sources

Flask `request.args/form/values/json/data/get_data()/files/cookies/headers`;
Django `request.GET/POST/body/COOKIES/META`; FastAPI/starlette
`request.query_params/path_params`; `sys.argv`. Module-level tainted globals
(`DATA = request.args`) propagate like any variable.

## False positives and recovery

- Parameterized SQL (`execute(sql, (uid,))`) is SANITIZED, not a defect.
- `subprocess.run([cmd, arg])` list form without `shell=True` is not command injection
  by itself; check argument taint only.
- `yaml.load(data, Loader=yaml.SafeLoader)` and `yaml.safe_load` are safe.
- `hashlib.md5(data, usedforsecurity=False)` is not weak crypto for security purposes.
- `if x in <constant set>:` guard followed by redirect/use of `x` is a valid
  allow-list pattern.
- Werkzeug debugger (`app.run(debug=True)`) is RCE-grade in production, PROVEN by config.

## AI audit

When reviewing Python HitDefects:

1. Fence every code block as `python`.
2. Copy `python:` signatures from the「签名:」lines; do not invent Java JNI descriptors.
3. Ask for supplement methods using those logical ids (`PythonMethodHintResolver`);
   `.py` file paths return the full file.
4. Recheck CANDIDATE traces; only source→sink flows with confirmed framework
   request input are PROVEN. `shell=True`, non-constant `eval`, and
   non-SafeLoader `yaml.load` findings without taint stay CANDIDATE.
