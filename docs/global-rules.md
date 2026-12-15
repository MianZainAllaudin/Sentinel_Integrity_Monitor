# **SENTINEL**

## **Global Development and Integration Contract**

**Document version:** 1.0\
**Prepared for:** Sentinel - Artifact Integrity Monitoring\
**Team:** Person 1 (Core Engine), Person 2 (Security and CI/CD), Person 3 (Backend, Vue Dashboard, Reports and Integration)\
**Status:** Recommended team-wide implementation contract. The team should agree to this document before finalizing public interfaces.

## **1. Why this document exists**

This document is the shared technical agreement for all three developers and every AI coding assistant used by the team. Its purpose is to prevent three independently written modules from using different filenames, function names, argument orders, JSON keys, data types, status values, paths, or error formats.

The approved proposal remains the source of truth for project scope. This document clarifies how to implement that scope. It does not authorize adding stretch goals or changing the proposal.

**Golden rule: agree on an interface before implementing the other side of that interface.** A developer or LLM must not silently rename a public function, change a JSON field, introduce a new status string, move a module, or change an endpoint because a different design seems easier.

When an implementation detail is not covered here, the relevant module owner proposes a decision in the team chat. The team records the decision here or in a versioned contract file before dependent code is changed.

## **2. Project scope to preserve**

Sentinel is a Windows-focused file integrity and tamper-detection application. Its approved core behavior is:

1. Register a trusted folder and create a baseline containing relative file paths, file sizes, modification times and SHA-256 hashes.
2. Verify the current folder against the saved baseline.
3. Report added, modified, deleted and moved files.
4. Allow a user to approve legitimate changes through an explicit ACCEPT operation.
5. Support `.sentinelignore` rules and streamed/chunked file hashing.
6. Protect the baseline using HMAC-SHA256.
7. Record scans in a hash-chained audit log.
8. Provide console output, JSON output, an HTML report, a local Vue-based dashboard and Discord or Slack webhook alerts.
9. Provide a GitHub Action for push and pull-request workflows, including high-severity classification for supply-chain-sensitive files and usable exit codes.
10. Include a threat model and a demonstrable, tested implementation.

Real-time monitoring, ACL tracking, GitHub API commit checks, a built-in scheduler and email alerts remain out of scope. Lockfile consistency checks, a signed artifact manifest and Windows toast notifications are stretch goals; do not start them until every core deliverable is complete and tested.

### **2.1 Add an internal feature-traceability sheet**

The proposal says the team narrowed its candidate list to 15 core deliverables and 3 stretch goals, but the implementation timeline does not map every promised core item to a specific owner, test and demonstration result. Do not change the locked proposal to solve this. Create `docs/feature-traceability.md` and give every approved requirement one row with these columns:

| ID  | Requirement from proposal | Core/stretch/out of scope | Owner | Module/function | Test name | Demo evidence |
| --- | ------------------------- | ------------------------- | ----- | --------------- | --------- | ------------- |

Use the proposal's wording as the source. Do not invent new core requirements to fill the table. Every core item must have an owner and a test before feature freeze. A feature is not complete because a screen or command exists; the test must prove the promised behavior.

## **3. Architecture and ownership**

### **3.1 The system must have one shared engine**

The core scanning and comparison logic must exist once in the Python package. The CLI, FastAPI backend and GitHub Action must call that same logic. Do not separately implement file hashing or change detection in the frontend, API or GitHub workflow.

Expected flow:

1. The shared Python package contains the core engine, security functions and reporting functions.
2. A shared application-service layer coordinates those functions for INIT, VERIFY and ACCEPT.
3. The CLI calls the application-service layer.
4. The FastAPI backend calls the same application-service layer.
5. The Vue dashboard calls only the FastAPI API.
6. The GitHub Action invokes the shared Sentinel CLI/package.

This means all entry points use one implementation of hashing, comparison, signature verification and severity classification.

### **3.2 Fixed ownership**

**Person 1 - Core Engine and CLI**

- Owns directory traversal, streamed SHA-256 hashing, baseline data creation, verification/diff logic, added/modified/deleted/moved detection and `.sentinelignore`.
- Owns CLI argument parsing and the documented command syntax.
- Must provide importable core functions, shared core models, CLI commands, unit tests, a sample baseline and a sample scan-result JSON file.

**Person 2 - Security and CI/CD**

- Owns HMAC-SHA256 signing and verification, key handling, hash-chained audit log, severity classification, GitHub Action YAML and Python wrapper, and CI exit-code behavior.
- Must provide security functions, audit functions, severity rules, Action workflow, security/CI tests and setup instructions.

**Person 3 - Backend, Dashboard, Reports and Integration**

- Owns the FastAPI backend, Vue dashboard, JSON scan-report exporter, HTML report generator, Discord/Slack webhook delivery, scan-history presentation and end-to-end integration coordination.
- Must provide API contracts, frontend code, report functions, webhook sender, integration tests, architecture document and assembled presentation.

**All three**

\- Share interface review, integration testing, README review, final demo and security review. Each member must contribute a working clean-clone installation and a rehearsed demonstration.

**Ownership correction:** The workload table assigns Discord/Slack webhook integration to Person 3, while the Phase 2 schedule assigns webhook setup to Person 2. Use one owner. Recommended decision: Person 3 owns webhook delivery because it is a reporting/notification output. Person 2 owns severity classification and GitHub Action behavior and supplies the severity/result data to Person 3. Person 2 must not create a second webhook sender.

**Documentation correction:** Each member writes the technical notes and setup steps for their own module. Person 3 assembles the architecture document and presentation but should not have to reverse-engineer undocumented work from the other members.

### **3.3 Rules for module boundaries**

- Core code must not import FastAPI, Vue, HTML templates, GitHub Actions or webhook code.
- Security code may use core data models, but core code must not depend on the security implementation.
- Reporting code consumes a completed scan result. It must not rescan the directory or invent file changes.
- The API calls shared Python services. It must not duplicate the CLI's business logic.
- The Vue frontend calls the API. It must not read baseline files, audit logs, HMAC keys or arbitrary local files directly.
- The GitHub Action invokes the agreed Sentinel command/package interface. It must not contain a second SHA-256 scanner.
- Avoid circular imports. Lower-level modules must never import higher-level API or UI modules.

## **4. Decisions to freeze before parallel coding**

These are recommended defaults. The team should confirm them once and then use them consistently.

| Decision                 | Recommended team standard                                                                           |
| ------------------------ | --------------------------------------------------------------------------------------------------- |
| Operating system target  | Windows 10/11 for the local application; GitHub-hosted runner for CI                                |
| Python                   | Python 3.11 for all team members, unless the team confirms one other common version before coding   |
| Backend                  | FastAPI; do not leave the code split between FastAPI and Flask                                      |
| Frontend                 | Vue 3 + Vite                                                                                        |
| Frontend language        | JavaScript for this project unless the whole team explicitly chooses TypeScript before scaffolding  |
| Hash algorithm           | SHA-256 for file content; HMAC-SHA256 for baseline authentication                                   |
| File hashing             | Stream files in fixed-size blocks (recommended 1 MiB); never read a whole large file into memory    |
| Timestamps               | UTC ISO-8601 strings for application events; integer `mtime_ns` for file metadata                   |
| Text encoding            | UTF-8 for JSON, configuration and text files                                                        |
| JSON                     | UTF-8, stable field names, deterministic serialization for signed payloads                          |
| Python naming            | `snake_case` functions/variables/modules; `PascalCase` classes; `UPPER_SNAKE_CASE` constants        |
| JavaScript naming        | `camelCase` functions/variables; `PascalCase` Vue components                                        |
| API prefix               | `/api/v1`                                                                                           |
| Local server binding     | `127.0.0.1`, not `0.0.0.0`                                                                          |
| Shared dependency source | One root `requirements.txt` or one agreed `pyproject.toml`; never keep conflicting dependency lists |

If the team chooses different versions or tools, update the decision table before implementation. Do not let each LLM independently choose a framework or package structure.

## **5. Required repository structure**

Use one Git repository and one agreed structure. Do not create personal copies of the application in separate folders and combine them at the end.

```
sentinel-project/
|
|-- .github/
|   `-- workflows/
|       `-- sentinel.yml
|
|-- src/
|   `-- sentinel/
|       |-- __init__.py
|       |-- __main__.py
|       |-- cli.py
|       |-- core/
|       |   |-- __init__.py
|       |   |-- models.py
|       |   |-- scanner.py
|       |   |-- baseline.py
|       |   |-- diff.py
|       |   `-- ignore.py
|       |
|       |-- security/
|       |   |-- __init__.py
|       |   |-- baseline_signer.py
|       |   `-- audit_log.py
|       |
|       |-- integrations/
|       |   |-- __init__.py
|       |   `-- severity.py
|       |
|       |-- reporting/
|       |   |-- __init__.py
|       |   |-- json_report.py
|       |   |-- html_report.py
|       |   `-- webhook.py
|       |
|       |-- api/
|       |   |-- __init__.py
|       |   |-- main.py
|       |   |-- routes.py
|       |   |-- schemas.py
|       |   `-- services.py
|       |
|       `-- config/
|           |-- __init__.py
|           `-- settings.py
|
|-- frontend/
|   |-- src/
|   |   |-- api/
|   |   |   `-- client.js
|   |   |-- components/
|   |   |-- views/
|   |   |-- App.vue
|   |   `-- main.js
|   |-- package.json
|   `-- vite.config.js
|
|-- tests/
|   |-- unit/
|   |   |-- core/
|   |   |-- security/
|   |   `-- reporting/
|   `-- integration/
|
|-- docs/
|   |-- architecture.md
|   |-- threat-model.md
|   |-- api-contract.md
|
|-- .sentinelignore
|-- .gitignore
|-- pyproject.toml
|-- requirements.txt
`-- README.md
```

Rules:

1. Keep the importable Python package under `src/sentinel/`.
2. Keep Vue code under `frontend/`; do not put frontend files inside the Python package.
3. Keep tests under `tests/`; test filenames start with `test_`.
4. Keep generated runtime state, local keys, local baselines and scan history out of Git. Add them to `.gitignore`.
5. Do not rename or relocate a shared file without team agreement and a repository-wide import update.
6. Do not commit `.env`, webhook URLs, HMAC secrets, personal paths, virtual environments, `node_modules`, caches or generated reports.
7. Keep one authoritative dependency file. If `pyproject.toml` and `requirements.txt` both exist, document which one is authoritative and keep them synchronized.

## **6. Naming and code conventions**

### **6.1 Python**

- Use `snake_case` for modules, functions and variables.
- Use `PascalCase` for classes and exception types.
- Use `UPPER_SNAKE_CASE` for constants and enum values where appropriate.
- Use `pathlib.Path` for filesystem paths, not manually concatenated path strings.
- Add type hints to public functions and shared models.
- Add a short docstring to every public function explaining arguments, return value and important errors.
- Keep functions focused. Do not create a single file containing scanning, signing, reporting and API logic.
- Do not use wildcard imports (`from module import *`).
- Do not silently swallow exceptions with empty `except` blocks.
- Do not use `print()` in reusable engine/security/reporting functions. Return a value or raise a documented exception; the CLI/API layer decides how to display it.
- Do not call `sys.exit()` inside reusable functions. Only the CLI entry point maps outcomes to process exit codes.
- Do not put credentials, absolute user-specific paths or machine-specific values in source code.

### **6.2 JavaScript and Vue**

- Use `camelCase` for variables and functions.
- Use `PascalCase` for Vue component filenames and component names.
- Use one API client module (`frontend/src/api/client.js`) for all HTTP requests.
- Do not hardcode API URLs in each component. Read the base URL from one Vite environment setting.
- Keep API response parsing and error handling in the API client or a shared helper.
- Components display state and call API functions; they do not implement file hashing or security rules.
- Use the exact API keys and status strings defined in this contract.

### **6.3 Naming must match across languages**

JSON keys use `snake_case` even when Vue uses `camelCase` internally. Example: API JSON sends `scan_id`; Vue may map it to `scanId` locally, but the JSON contract must remain `scan_id`.

## **7. Canonical data contracts**

These schemas are the most important integration rules in this document. Every member and every LLM must follow the same keys, types and status strings.

### **7.1 File snapshot**

A file snapshot represents one file at one scan time.

```
{
  "path": "src/main.py",
  "sha256": "64-character-lowercase-hex-digest",
  "size_bytes": 1234,
  "mtime_ns": 1730000000000000000
}
```

Rules:

- `path` is relative to the monitored root, never an absolute path.
- Use forward slashes (`/`) in stored relative paths, even on Windows.
- `sha256` is lowercase hexadecimal.
- `size_bytes` is a non-negative integer.
- `mtime_ns` is an integer from the filesystem metadata.
- Preserve the original display path, but compare Windows paths case-insensitively.
- Detect case-insensitive path collisions rather than silently treating two files as one.

### **7.2 Baseline payload**

The baseline payload is the data that gets authenticated. The signature must be stored outside the payload so the team knows exactly which bytes are signed.

```
{
  "schema_version": 1,
  "root_path": "C:/Projects/MyApp",
  "created_at": "2026-11-14T12:30:00Z",
  "hash_algorithm": "sha256",
  "files": {
    "README.md": {
      "path": "README.md",
      "sha256": "64-character-lowercase-hex-digest",
      "size_bytes": 1234,
      "mtime_ns": 1730000000000000000
    },
    "src/main.py": {
      "path": "src/main.py",
      "sha256": "64-character-lowercase-hex-digest",
      "size_bytes": 456,
      "mtime_ns": 1730000000000000000
    }
  }
}
```

The signed baseline envelope is:

```
{
  "payload": {
    "schema_version": 1,
    "root_path": "C:/Projects/MyApp",
    "created_at": "2026-11-14T12:30:00Z",
    "hash_algorithm": "sha256",
    "files": {}
  },
  "signature": {
    "algorithm": "hmac-sha256",
    "key_id": "local-v1",
    "value": "hex-encoded-hmac-digest"
  }
}
```

The empty `files` object above is illustrative only. A real baseline contains the snapshots for all included files.

Baseline rules:

The Markdown content continues below. Keep the code blocks intact when copying.

## **7.3 Deterministic HMAC serialization**

Person 2 must use one canonical serialization method, and the same method for signing and verification:

```
canonical_bytes = json.dumps(    payload,    sort_keys=True,    separators=(",", ":"),    ensure_ascii=False,).encode("utf-8")
```

Calculate the signature using HMAC-SHA256 and compare supplied and calculated signatures with `hmac.compare_digest()`. Do not use ordinary string equality for the security comparison.

Key rules:

- The HMAC key must be randomly generated and must not be committed to Git.
- Read the key from one documented configuration source, recommended environment variable `SENTINEL_HMAC_KEY`.
- Never store the key beside the baseline inside the monitored folder.
- Never print the key, include it in an API response, write it to a report or include it in an exception message.
- Missing key, wrong key and invalid signature must be explicit errors. Do not silently create a new key during VERIFY because that would make old baselines unverifiable.
- Document the threat-model limitation: HMAC only protects against an attacker who cannot obtain or use the secret key. If the attacker controls the same user account and can read the key, HMAC alone cannot guarantee protection.

## **7.4 Change record**

Every detected change uses this structure:

```
{
  "status": "MODIFIED",
  "path": "src/main.py",
  "old_path": null,
  "new_path": "src/main.py",
  "old_sha256": "old-64-character-digest",
  "new_sha256": "new-64-character-digest",
  "old_size_bytes": 100,
  "new_size_bytes": 120,
  "severity": "MEDIUM",
  "reason": "SHA-256 content hash changed"
}
```

Allowed `status` values, written exactly:

- `ADDED`
- `MODIFIED`
- `DELETED`
- `MOVED`

Allowed `severity` values, written exactly:

- `LOW`
- `MEDIUM`
- `HIGH`

Rules:

- Use `old_path` and `new_path` for a move. For non-move changes, set whichever field does not apply to `null`.
- `path` is the primary display path. For a move, use the new path and retain the old path in `old_path`.
- Missing old/new hashes and sizes are `null`, not the strings `"None"`, `"null"` or an empty string.
- Severity is assigned by Person 2's classification function. Core detection must not contain a second independent list of critical file patterns.
- `reason` is a concise human-readable explanation, not a stack trace.

## **7.5 Scan result**

Every VERIFY operation returns one `ScanResult`-equivalent object and the CLI, API, JSON exporter and HTML report use the same logical structure.

```
{
  "schema_version": 1,
  "scan_id": "unique-uuid",
  "root_path": "C:/Projects/MyApp",
  "started_at": "2026-11-14T12:40:00Z",
  "completed_at": "2026-11-14T12:40:02Z",
  "status": "CHANGED",
  "summary": {
    "added": 1,
    "modified": 2,
    "deleted": 0,
    "moved": 1,
    "errors": 0
  },
  "changes": [],
  "errors": []
}
```

Allowed overall scan `status` values:

- `CLEAN`: scan completed and no changes were found.
- `CHANGED`: scan completed and one or more changes were found.
- `ERROR`: scan could not complete reliably because of filesystem or application errors.
- `BASELINE_INVALID`: the baseline could not be trusted or authenticated.

Each item in `errors` uses:

```
{
  "code": "FILE_ACCESS_DENIED",
  "path": "src/private.txt",
  "message": "The file could not be read."
}
```

Do not call an incomplete scan `CLEAN`. A permission error, unstable file read or missing required file must be visible in the result. Reports and the GUI must show the error count.

## **7.6 Audit event**

The audit log is append-only JSON Lines (`.jsonl`), one JSON object per line. Each event contains:

```
{
  "sequence": 1,
  "timestamp": "2026-11-14T12:40:02Z",
  "event_type": "VERIFY_COMPLETED",
  "scan_id": "unique-uuid",
  "previous_hash": "64-character-hex-or-64-zeroes-for-first-entry",
  "payload": {
    "status": "CHANGED",
    "change_count": 4
  },
  "entry_hash": "64-character-lowercase-hex-digest"
}
```

Rules:

- `sequence` increases by exactly one.
- The first entry uses 64 zeroes as `previous_hash`.
- Every later entry references the preceding entry's `entry_hash`.
- Compute the current entry hash from canonical JSON of all entry fields except `entry_hash` itself.
- Verify sequence continuity, previous-hash links and each calculated entry hash.
- Log INIT, VERIFY, ACCEPT and failed security checks where appropriate.
- Do not rewrite old events during normal operation.
- Document the limitation: a local hash chain detects edits or removal in the middle when a later link remains, but a person who can replace the entire log can recompute the chain. Without a separately protected checkpoint, a valid-looking replacement or tail truncation cannot always be detected. Do not claim the log makes history impossible to alter.

## **8. Exact Python interfaces to agree before implementation**

The following signatures are the recommended public interfaces between modules. The team must approve these names and signatures before parallel implementation. They are deliberately small: each member can build and test their module without importing another member's private implementation details.

### **8.1 Shared models (**`src/sentinel/core/models.py`**)**

Define these shared models once. Recommended implementation: Python dataclasses and string-valued enums. Do not create slightly different copies of these classes in the API, reporting or frontend modules.

```
@dataclass(frozen=True)class FileSnapshot:    path: str    sha256: str    size_bytes: int    mtime_ns: int@dataclass(frozen=True)class ScanError:    code: str    path: str | None    message: str@dataclass(frozen=True)class ChangeRecord:    status: str    path: str    old_path: str | None    new_path: str | None    old_sha256: str | None    new_sha256: str | None    old_size_bytes: int | None    new_size_bytes: int | None    severity: str    reason: str@dataclassclass BaselineData:    schema_version: int    root_path: str    created_at: str    hash_algorithm: str    files: dict[str, FileSnapshot]@dataclassclass ScanResult:
```

All fields and serialized names must match Sections 7.1-7.6. If Python dataclasses are converted to JSON, use one serializer/helper so the API and reporters cannot produce different field names. Do not serialize Python class names or enum representations into JSON. Serialize enum values as their exact string values.

### **8.2 Person 1 - core module signatures**

`src/sentinel/core/scanner.py`

```
def scan_directory(    root: Path,    ignore_file: Path | None = None,    chunk_size: int = 1_048_576,) -> tuple[list[FileSnapshot], list[ScanError]]:    ...
```

- `root` is the monitored folder.
- `ignore_file` defaults to `<root>/.sentinelignore` when it exists.
- `chunk_size` is in bytes; use the agreed default unless a test explicitly supplies another value.
- Return snapshots and errors separately. Do not silently discard errors.

`src/sentinel/core/baseline.py`

```
def build_baseline(    root: Path,    snapshots: list[FileSnapshot],) -> BaselineData:    ...
```

`src/sentinel/core/diff.py`

```
def compare_snapshots(    baseline: BaselineData,    current_snapshots: list[FileSnapshot],    scan_errors: list[ScanError] | None = None,) -> ScanResult:    ...
```

The core functions return data. They do not print, write HTML, send webhooks, expose API responses or call `sys.exit()`. The application layer decides how to store and display results.

### **8.3 Person 2 - security and severity signatures**

`src/sentinel/security/baseline_signer.py`

```
def sign_baseline(    payload: BaselineData,    key: bytes,    key_id: str = "local-v1",) -> dict[str, object]:    ...def verify_baseline(    envelope: dict[str, object],    key: bytes,) -> BaselineData:    ...
```

`verify_baseline` must raise a documented security exception if the envelope is malformed or the signature is invalid. It must never return unverified data as though it were trusted.

`src/sentinel/security/audit_log.py`

```
def append_audit_event(    log_path: Path,    event_type: str,    scan_id: str | None,    payload: dict[str, object],) -> dict[str, object]:    ...def verify_audit_chain(    log_path: Path,) -> dict[str, object]:    ...
```

The verification result must include at least `valid: bool`, `entries_checked: int` and `error: str | None`. Do not make the caller parse console text to know whether the chain is valid.

`src/sentinel/integrations/severity.py`

```
def classify_change(change: ChangeRecord) -> str:    ...def apply_severity(result: ScanResult) -> ScanResult:    ...
```

The only valid returned severity strings are `LOW`, `MEDIUM` and `HIGH`. This module owns all sensitive-path patterns.

### **8.4 Person 3 - application, reports and notification signatures**

Add one shared orchestration file: `src/sentinel/application.py`. Person 3 owns integration of the core and security modules here. It is used by both the CLI and API so there is only one INIT/VERIFY/ACCEPT workflow.

Define these configuration/result models in shared modules before implementation:

```
@dataclass(frozen=True)class AppSettings:    state_dir: Path    hmac_key: bytes    baseline_path: Path | None = None    audit_log_path: Path | None = None    ignore_file: Path | None = None    hash_chunk_size: int = 1_048_576    webhook_provider: str | None = None    webhook_url: str | None = None@dataclass(frozen=True)class OperationResult:    operation: str    success: bool**Important:** Copy the messages in their displayed order into a single `.md` file. Do not create separate files for each part.One recommendation before sharing it: have all three members agree on the proposed function signatures, framework and CI baseline strategy first. The document is a proposed team contract, not evidence that those interfaces already exist in your code.
```
