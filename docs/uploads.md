# Resumable evidence uploads

Evidence images are often several GiB, and a break in the network or a closed laptop must not force an officer to start again. The backend therefore accepts uploads in chunks and lets the client resume from the last confirmed byte.

This page is the contract between the backend upload service (Faisal, task FAI-4), the intake service that takes over a finished upload (Adel, ADL-2) and the frontend upload component (Adel, ADL-5).

## Why uploads bypass Streamlit

Streamlit's built-in file uploader holds the whole file in the Streamlit server's memory and stops at 200 MB unless reconfigured. Neither fits multi-GiB evidence. The browser sends the bytes straight to the backend instead, and the Streamlit page only shows progress and the result. Inside Docker Compose this is why the frontend knows two backend addresses: `EVISEAL_API_URL` for its own server-side calls and `EVISEAL_PUBLIC_API_URL` for the browser.

## Protocol

The backend implements a subset of the [tus 1.0.0](https://tus.io/protocols/resumable-upload) resumable upload protocol: the core protocol plus the creation and termination extensions. Using an existing protocol means the frontend can use a maintained client such as tus-js-client or Uppy, and a script can use a tus client library or eviSeal's own Python client.

All endpoints sit under `/api/v1/uploads`. Every request except `OPTIONS` needs a valid session (`Authorization: Bearer <token>`) and the `Tus-Resumable: 1.0.0` header; a request without it gets 412 with `Tus-Version: 1.0.0`. Every reply under this path carries `Tus-Resumable: 1.0.0`, errors included.

The code is split the same way as the rest of the backend: `server/services/uploads.py` holds every rule, `server/api/routes/uploads.py` translates HTTP, and `server/api/tus.py` parses the tus headers. Shared values (`UPLOADS_PATH`, `TUS_VERSION`, the upload ID format) live in `eviseal.contracts.api` so the server and the client never repeat them.

| Step | Request | Backend behaviour |
| --- | --- | --- |
| Discover | `OPTIONS /api/v1/uploads` | Replies 204 with `Tus-Version`, `Tus-Extension: creation,termination` and `Tus-Max-Size`. Needs no session. |
| Create | `POST /api/v1/uploads` with `Upload-Length` and `Upload-Metadata` | Checks the user is a seizing officer assigned to the case, the length is within `EVISEAL_UPLOAD_MAX_BYTES` (413 otherwise) and the disk has room (507 otherwise). Creates a session bound to that user and case. Replies 201 with `Location`. An empty file is complete at once. |
| Resume | `HEAD /api/v1/uploads/<id>` | Replies with the current `Upload-Offset` and `Upload-Length`. |
| Send a chunk | `PATCH /api/v1/uploads/<id>` with `Upload-Offset`, `Content-Length` and `Content-Type: application/offset+octet-stream` | Accepts the chunk only if the offset equals the stored offset (409 otherwise), the chunk is within `EVISEAL_UPLOAD_CHUNK_MAX_BYTES` and it does not run past `Upload-Length` (413 otherwise). Streams the body to disk, flushes it, then replies 204 with the new offset. A wrong content type gets 415 and a missing length 411. |
| Cancel | `DELETE /api/v1/uploads/<id>` | Deletes the session and its staged bytes. |
| Register | `POST /api/v1/cases/<case_id>/items` with the upload ID | Once the offset equals the length, hands the upload to intake. Intake moves the bytes into the evidence store, hashes them, verifies storage and signs the intake certificate. |

### Upload-Metadata keys

`Upload-Metadata` is a comma-separated list of `key base64(value)` pairs, as tus defines it, at most 4 KiB long. A malformed header or a repeated key gets 400.

| Key | Required | Meaning |
| --- | --- | --- |
| `case_id` | Yes | The case the evidence belongs to |
| `filename` | Yes | The uploader's name for the file, 1 to 255 characters with no control characters. Recorded as a claim only. |
| `sha256` | No | A SHA-256 the uploader declares, as 64 lowercase hex characters. Intake compares it with its own hash. |

## Rules

- Only the user who created a session can send to it, check it or cancel it. Any other user gets 404, so the session's existence is not revealed.
- The backend confirms an offset only after the chunk is flushed to disk. A confirmed byte survives a backend restart.
- If the connection breaks mid-chunk, the bytes that arrived are kept and confirmed, so the client resumes after them. Stray bytes past the confirmed offset, left by a crash between writing and confirming, are cut off before the next chunk is written.
- Chunks land in `EVISEAL_DATA_DIR/uploads` (mode 0700), apart from the originals, in files named `<upload ID>.part` (mode 0600). Staged files are never served back to anyone.
- Upload IDs are 32 random URL-safe characters. Anything that does not look like one is treated as not found before it reaches a path or a query.
- Idle sessions expire after `EVISEAL_UPLOAD_SESSION_TTL_SECONDS`. Each chunk restarts the timer in the database when it starts and again when it finishes, so cleanup in any process leaves an upload with a chunk in progress alone. Expired sessions answer 404. Opening a new session deletes expired ones and their bytes, and `eviseal-server uploads cleanup` does the same on demand, for example from cron.
- Before accepting a new session, the backend adds up the bytes every open upload still expects, plus the new length, and refuses with 507 unless `EVISEAL_UPLOAD_FREE_SPACE_MARGIN_BYTES` would stay free. Two sessions opened at the same instant can both pass this check; the margin absorbs that, so keep it larger than the biggest upload you expect.
- One chunk at a time per upload. A second `PATCH` while one is being written gets 409. The registry that enforces this lives in the backend process; the pilot runs one backend process, and the final offset update (which only matches the offset the chunk started from) stops a lost update if that ever changes.
- The file name from `Upload-Metadata` is recorded as a claim. It never becomes part of a storage path.
- A declared SHA-256 is optional. Intake always hashes the stored bytes itself. If a declared value differs, intake refuses to register the item and logs the refusal.
- Upload sessions are operational state, not evidence. The custody chain starts at intake (A4 section 7), when the item is registered and certified. Refused or failed registrations are logged.

## Limits

| Setting | Default | Purpose |
| --- | --- | --- |
| `EVISEAL_UPLOAD_MAX_BYTES` | 64 GiB | Largest single item |
| `EVISEAL_UPLOAD_CHUNK_MAX_BYTES` | 64 MiB | Largest body for one PATCH request |
| `EVISEAL_UPLOAD_SESSION_TTL_SECONDS` | 86,400 | Idle time before a session expires |
| `EVISEAL_UPLOAD_TOKEN_IDLE_SECONDS` | 600 | Idle time before an upload token stops working; each request, and each chunk that finishes, extends it |
| `EVISEAL_UPLOAD_FREE_SPACE_MARGIN_BYTES` | 1 GiB | Disk space that must stay free once every open upload finishes |

## Handing over to intake

Intake (ADL-2) calls `uploads.claim_completed_upload(session, ctx, settings, upload_id)` inside its own unit of work. It checks that the caller owns the upload, that it has not expired and that every byte has arrived, then marks it consumed and returns a `CompletedUpload` with the staged file's path, the case, the claimed file name and any declared SHA-256. If intake's unit of work rolls back, the upload is complete and unclaimed again. Intake moves the staged file into the evidence store only after everything else has succeeded. Cleanup never touches a consumed upload.

## Python client

`EvisealClient.upload_file(path, case_id)` uploads a file and returns its upload ID. Before each chunk it asks the backend for the offset, so a dropped connection costs at most one chunk, and a 409 makes it ask again. It allows `max_retries` failed attempts in a row (3 by default) before it raises, waiting `retry_wait_seconds` (1 by default) before the first retry and twice as long before each further one, up to 30 seconds. To resume after the program itself restarts or gives up, pass `on_created=`, a function that receives the new upload ID before any bytes are sent, and save that ID. Then call `upload_file` again with `upload_id=` set to it. The client refuses if the backend's length differs from the file's size. `cancel_upload(upload_id)` cancels an upload. Keep `chunk_bytes` (8 MiB by default) at or under the backend's chunk limit.

## Notes for the frontend

- Use a tus client in a Streamlit component, pointed at `EVISEAL_PUBLIC_API_URL`. Never give the component the session token, which stays in the server-side Streamlit session (`docs/security.md`). Instead, the frontend server calls `EvisealClient.issue_upload_token(case_id)` (`POST /api/v1/cases/<case_id>/upload-tokens`, signed in with the session) and passes only the returned upload token to the component, which sends it in the `Authorization: Bearer` header. An upload token works only on the upload routes and only for its case, stops working after `EVISEAL_UPLOAD_TOKEN_IDLE_SECONDS` without use (each request extends it, and so does each chunk when it finishes, so a chunk that takes longer than that still leaves a working token), and ends when the session that asked for it ends. Ask for a new one if the component gets 401.
- The backend's `EVISEAL_ALLOWED_ORIGINS` must list the frontend's address, or the browser will block the requests. Docker Compose sets this already. The backend's CORS settings allow the tus methods (`PATCH`, `HEAD`, `DELETE`) and request headers (`Upload-Length`, `Upload-Offset`, `Upload-Metadata`, `Tus-Resumable`), and expose the response headers a browser client reads (`Location`, `Upload-Offset`, `Upload-Length`, `Tus-Resumable`, `Tus-Version`, `Tus-Extension`, `Tus-Max-Size`).
- Let the tus client store the upload URL locally so a reloaded page can resume.
- After the final chunk, call the register endpoint and show the intake result from the backend: the item ID, the SHA-256 and the certificate.
