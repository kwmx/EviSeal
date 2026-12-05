# Resumable evidence uploads

Evidence images are often several GiB, and a break in the network or a closed laptop must not force an officer to start again. The backend therefore accepts uploads in chunks and lets the client resume from the last confirmed byte.

This page is the contract between the backend upload service (Faisal, task FAI-4), the intake service that takes over a finished upload (Adel, ADL-2) and the frontend upload component (Adel, ADL-5).

## Why uploads bypass Streamlit

Streamlit's built-in file uploader holds the whole file in the Streamlit server's memory and stops at 200 MB unless reconfigured. Neither fits multi-GiB evidence. The browser sends the bytes straight to the backend instead, and the Streamlit page only shows progress and the result. Inside Docker Compose this is why the frontend knows two backend addresses: `EVISEAL_API_URL` for its own server-side calls and `EVISEAL_PUBLIC_API_URL` for the browser.

## Protocol

The backend implements a subset of the [tus 1.0.0](https://tus.io/protocols/resumable-upload) resumable upload protocol: the core protocol plus the creation and termination extensions. Using an existing protocol means the frontend can use a maintained client such as tus-js-client or Uppy, and a script can use a tus client library or eviSeal's own Python client.

All endpoints sit under `/api/v1/uploads`, need a valid session (`Authorization: Bearer <token>`), and send `Tus-Resumable: 1.0.0`.

| Step | Request | Backend behaviour |
| --- | --- | --- |
| Create | `POST /api/v1/uploads` with `Upload-Length` and `Upload-Metadata` (case_id, file name, optional declared SHA-256) | Checks the user is an officer assigned to the case and the length is within `EVISEAL_UPLOAD_MAX_BYTES`. Creates a session bound to that user and case. Replies 201 with `Location`. |
| Resume | `HEAD /api/v1/uploads/<id>` | Replies with the current `Upload-Offset` and `Upload-Length`. |
| Send a chunk | `PATCH /api/v1/uploads/<id>` with `Upload-Offset` and `Content-Type: application/offset+octet-stream` | Accepts the chunk only if the offset equals the stored offset (409 otherwise) and the chunk is within `EVISEAL_UPLOAD_CHUNK_MAX_BYTES`. Appends, flushes to disk, then replies 204 with the new offset. |
| Cancel | `DELETE /api/v1/uploads/<id>` | Deletes the session and its staged bytes. |
| Register | `POST /api/v1/cases/<case_id>/items` with the upload ID | Once the offset equals the length, hands the upload to intake. Intake moves the bytes into the evidence store, hashes them, verifies storage and signs the intake certificate. |

## Rules

- Only the user who created a session can send to it, check it or cancel it. Any other user gets 404, so the session's existence is not revealed.
- The backend confirms an offset only after the chunk is flushed to disk. A confirmed byte survives a backend restart.
- Chunks land in `EVISEAL_DATA_DIR/uploads`, apart from the originals. Staged files are never served back to anyone.
- Idle sessions expire after `EVISEAL_UPLOAD_SESSION_TTL_SECONDS`, and a cleanup step deletes their bytes.
- The backend checks free disk space before accepting a new session.
- The file name from `Upload-Metadata` is recorded as a claim. It never becomes part of a storage path.
- A declared SHA-256 is optional. Intake always hashes the stored bytes itself. If a declared value differs, intake refuses to register the item and logs the refusal.
- Upload sessions are operational state, not evidence. The custody chain starts at intake (A4 section 7), when the item is registered and certified. Refused or failed registrations are logged.

## Limits

| Setting | Default | Purpose |
| --- | --- | --- |
| `EVISEAL_UPLOAD_MAX_BYTES` | 64 GiB | Largest single item |
| `EVISEAL_UPLOAD_CHUNK_MAX_BYTES` | 64 MiB | Largest body for one PATCH request |
| `EVISEAL_UPLOAD_SESSION_TTL_SECONDS` | 86,400 | Idle time before a session expires |

## Notes for the frontend

- Use a tus client in a Streamlit component, pointed at `EVISEAL_PUBLIC_API_URL`, and pass the session token in the `Authorization` header.
- The backend's `EVISEAL_ALLOWED_ORIGINS` must list the frontend's address, or the browser will block the requests. Docker Compose sets this already. FAI-4 adds the tus methods (`PATCH`, `HEAD`, `DELETE`) and request headers (`Upload-Length`, `Upload-Offset`, `Upload-Metadata`, `Tus-Resumable`) to the backend's CORS settings, and exposes the response headers the browser client must read (`Location`, `Upload-Offset`, `Upload-Length`, `Tus-Resumable`). The repository base allows only `GET` and `POST`.
- Let the tus client store the upload URL locally so a reloaded page can resume.
- After the final chunk, call the register endpoint and show the intake result from the backend: the item ID, the SHA-256 and the certificate.
