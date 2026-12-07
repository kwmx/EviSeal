/*
 * Browser upload component for the Register evidence screen.
 *
 * Owner: Adel Alrashdi (@adel14saad), task ADL-5
 * Design: docs/uploads.md (tus 1.0.0 core and creation, termination), mockup
 * register.html, docs/security.md (upload tokens).
 *
 * The browser sends the file straight to the backend in chunks, so a
 * multi-GiB image never passes through Streamlit. It holds only the upload
 * token the frontend server asked for, never the session token. When the
 * backend answers 401 the component asks the Python side for a new token and
 * carries on from the last confirmed byte.
 *
 * Every value from the page or the backend is written with textContent, never
 * as HTML. The upload address in a Location header is accepted only if it is
 * on the backend's own origin, under the uploads path, with a well-formed ID.
 */

const UPLOAD_ID = /^[A-Za-z0-9_-]{16,64}$/;
const MAX_RETRIES = 3;
const STORAGE_PREFIX = "eviseal-upload:";

// Uploads outlive a Streamlit rerun, which calls this module again with new
// data. They are kept here, one for each case and form round.
const uploads = new Map();

export default function (component) {
  const { data, parentElement, setStateValue, setTriggerValue } = component;
  const slot = `${data.caseId}:${data.round}`;
  let upload = uploads.get(slot);
  if (upload === undefined) {
    upload = new Upload(data);
    uploads.set(slot, upload);
  }
  upload.update(data, setStateValue, setTriggerValue);
  const view = upload.mount(parentElement);
  // Unmounting only removes the view. A running upload keeps going, and the
  // next mount shows where it got to.
  return () => upload.unmount(view);
}

class TokenExpired extends Error {}

class UploadFailed extends Error {}

class Upload {
  constructor(data) {
    this.data = data;
    this.notify = () => {};
    this.setState = () => {};
    this.view = null;
    this.state = "idle";
    this.file = null;
    this.url = null;
    this.offset = 0;
    this.message = "";
    this.controller = null;
    this.tokenWaiter = null;
    // Counts calls to start(), so a loop left over from before a pause stops.
    this.run = 0;
  }

  update(data, setStateValue, setTriggerValue) {
    const tokenChanged = data.token !== this.data.token;
    this.data = data;
    this.setState = setStateValue;
    this.notify = setTriggerValue;
    if (tokenChanged && this.tokenWaiter !== null) {
      const resume = this.tokenWaiter;
      this.tokenWaiter = null;
      resume();
    }
  }

  // --- View ---------------------------------------------------------------

  mount(parentElement) {
    const view = document.createElement("div");
    view.className = "es-field";
    parentElement.replaceChildren(view);
    this.view = view;
    this.render();
    return view;
  }

  unmount(view) {
    if (this.view === view) {
      this.view = null;
    }
    view.remove();
  }

  render() {
    const view = this.view;
    if (view === null) {
      return;
    }
    const label = element("span", "es-label", "File");
    const drop = element("div", "es-drop");
    drop.setAttribute("role", "group");
    drop.setAttribute("aria-label", "File");

    if (this.file === null) {
      drop.append(this.chooser());
    } else {
      const top = element("div", "es-row");
      top.style.justifyContent = "space-between";
      const name = document.createElement("div");
      name.append(element("strong", "", this.file.name));
      name.append(element("div", "es-small es-muted", formatSize(this.file.size)));
      top.append(name, this.controls());
      drop.append(top);
      drop.append(this.progress());
    }
    if (this.message) {
      drop.append(element("div", "es-small es-muted", this.message));
    }
    view.replaceChildren(label, drop);
  }

  chooser() {
    const row = element("div", "es-row");
    const input = document.createElement("input");
    input.type = "file";
    input.hidden = true;
    input.addEventListener("change", () => {
      if (input.files && input.files.length === 1) {
        this.choose(input.files[0]);
      }
    });
    const button = element("button", "es-btn es-btn--sm", "Choose file");
    button.type = "button";
    button.disabled = Boolean(this.data.blocked);
    button.addEventListener("click", () => input.click());
    row.append(input, button);
    row.append(element("span", "es-small es-muted", this.data.blocked || "No file chosen yet."));
    return row;
  }

  controls() {
    const row = element("div", "es-row");
    if (this.state === "uploading" || this.state === "waiting") {
      row.append(this.button("Pause", "es-btn es-btn--sm", () => this.pause()));
    } else if (this.state === "paused") {
      row.append(this.button("Resume", "es-btn es-btn--sm", () => this.start()));
    }
    // Also offered once finished, so an upload that intake refused can be
    // dropped and the file chosen again.
    row.append(
      this.button("Cancel upload", "es-btn es-btn--sm es-btn--danger", () => this.cancel()),
    );
    return row;
  }

  button(text, className, onClick) {
    const button = element("button", className, text);
    button.type = "button";
    button.addEventListener("click", onClick);
    return button;
  }

  progress() {
    const total = this.file.size;
    const percent = total === 0 ? 100 : Math.floor((this.offset / total) * 100);
    const bar = element("div", "es-progress");
    bar.setAttribute("role", "progressbar");
    bar.setAttribute("aria-valuemin", "0");
    bar.setAttribute("aria-valuemax", "100");
    bar.setAttribute("aria-valuenow", String(percent));
    bar.setAttribute("aria-label", "Upload progress");
    const fill = document.createElement("span");
    fill.style.width = `${percent}%`;
    bar.append(fill);
    return bar;
  }

  say(state, message) {
    this.state = state;
    this.message = message;
    this.render();
  }

  // --- Actions ------------------------------------------------------------

  choose(file) {
    this.file = file;
    this.setState("chosen", true);
    this.url = null;
    this.offset = 0;
    this.start();
  }

  pause() {
    this.state = "paused";
    if (this.controller !== null) {
      this.controller.abort();
    }
    this.say("paused", `${this.uploaded()} Paused. Resume continues from the last confirmed byte.`);
  }

  async cancel() {
    if (this.controller !== null) {
      this.controller.abort();
      // The DELETE below must not carry the signal that was just aborted.
      this.controller = null;
    }
    const url = this.url;
    this.forget();
    this.file = null;
    this.url = null;
    this.offset = 0;
    this.setState("chosen", false);
    this.notify("cancelled", Date.now());
    this.say("idle", "");
    if (url === null) {
      return;
    }
    // Best effort: the backend deletes an idle upload when it expires anyway,
    // but until then its bytes count against the server's free space.
    try {
      await this.send("DELETE", url, {});
    } catch (error) {
      if (error instanceof TokenExpired) {
        await this.newToken();
        await this.send("DELETE", url, {}).catch(() => {});
      }
    }
  }

  async start() {
    if (this.file === null || this.data.blocked) {
      return;
    }
    this.run += 1;
    const run = this.run;
    this.controller = new AbortController();
    this.say("uploading", this.uploaded());
    let failures = 0;
    while (this.state === "uploading" && run === this.run) {
      try {
        if (this.url === null) {
          this.url = this.remembered() || (await this.create());
        }
        await this.resync();
        if (this.offset === this.file.size) {
          this.finish();
          return;
        }
        await this.sendChunk();
        failures = 0;
        this.say("uploading", this.uploaded());
      } catch (error) {
        if (this.state !== "uploading" || run !== this.run) {
          return; // Paused, cancelled or restarted while a request was running.
        }
        if (error instanceof TokenExpired) {
          this.state = "waiting";
          this.render();
          await this.newToken();
          if (this.state === "waiting" && run === this.run) {
            this.state = "uploading";
          }
        } else if (error instanceof UploadFailed) {
          this.say("failed", error.message);
          return;
        } else if (failures < MAX_RETRIES) {
          failures += 1;
          await wait(1000 * 2 ** (failures - 1));
        } else {
          this.say(
            "paused",
            `${this.uploaded()} The connection dropped. Resume continues from the last ` +
              "confirmed byte.",
          );
          return;
        }
      }
    }
  }

  finish() {
    this.say("finished", `${formatSize(this.file.size)} uploaded. You can register it now.`);
    this.notify("finished", {
      upload_id: this.url.split("/").pop(),
      file_name: this.file.name,
      size: this.file.size,
    });
  }

  newToken() {
    // The Python side issues a new upload token and reruns, which calls
    // update() with it and resolves this promise.
    return new Promise((resolve) => {
      this.tokenWaiter = resolve;
      this.notify("token_expired", Date.now());
    });
  }

  // --- tus requests -------------------------------------------------------

  async create() {
    const pairs = [
      ["case_id", this.data.caseId],
      ["filename", this.file.name],
    ];
    if (this.data.sha256) {
      pairs.push(["sha256", this.data.sha256]);
    }
    const metadata = pairs.map(([key, value]) => `${key} ${base64(value)}`).join(",");
    const reply = await this.send("POST", this.data.apiBase + this.data.uploadsPath, {
      "Upload-Length": String(this.file.size),
      "Upload-Metadata": metadata,
    });
    if (reply.status !== 201) {
      throw new UploadFailed(createRefusal(reply.status));
    }
    const url = this.checkedLocation(reply.headers.get("Location"));
    this.remember(url);
    return url;
  }

  async resync() {
    const reply = await this.send("HEAD", this.url, {});
    if (reply.status === 404 || reply.status === 410) {
      // Expired, cancelled or already registered: start a fresh upload.
      this.forget();
      this.url = await this.create();
      this.offset = 0;
      return;
    }
    if (!reply.ok) {
      throw new UploadFailed(chunkRefusal(reply.status));
    }
    const offset = Number(reply.headers.get("Upload-Offset"));
    const length = Number(reply.headers.get("Upload-Length"));
    if (!Number.isSafeInteger(offset) || length !== this.file.size || offset > length) {
      this.forget();
      throw new UploadFailed(
        "The backend holds a different upload for this file. Cancel it and choose the file " +
          "again.",
      );
    }
    this.offset = offset;
  }

  async sendChunk() {
    const end = Math.min(this.offset + this.data.chunkBytes, this.file.size);
    const reply = await this.send(
      "PATCH",
      this.url,
      {
        "Upload-Offset": String(this.offset),
        "Content-Type": "application/offset+octet-stream",
      },
      this.file.slice(this.offset, end),
    );
    if (reply.status === 409) {
      return; // The next resync reads the backend's offset.
    }
    if (reply.status !== 204) {
      throw new UploadFailed(chunkRefusal(reply.status));
    }
    this.offset = Number(reply.headers.get("Upload-Offset"));
  }

  async send(method, url, headers, body) {
    const reply = await fetch(url, {
      method,
      body,
      signal: this.controller ? this.controller.signal : undefined,
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      headers: {
        ...headers,
        Authorization: `Bearer ${this.data.token}`,
        "Tus-Resumable": this.data.tusVersion,
      },
    });
    if (reply.status === 401) {
      throw new TokenExpired();
    }
    return reply;
  }

  checkedLocation(location) {
    const base = new URL(this.data.apiBase);
    let url;
    try {
      url = new URL(location || "", base);
    } catch {
      url = null;
    }
    const prefix = `${this.data.uploadsPath}/`;
    if (
      url === null ||
      url.origin !== base.origin ||
      !url.pathname.startsWith(prefix) ||
      !UPLOAD_ID.test(url.pathname.slice(prefix.length)) ||
      url.search ||
      url.hash
    ) {
      throw new UploadFailed("The backend gave an upload address eviSeal does not accept.");
    }
    return url.href;
  }

  // --- Resuming after a reload --------------------------------------------

  storageKey() {
    // The declared SHA-256 is part of the key: it was sent when the upload was
    // created, so a corrected hash needs a new upload.
    const file = this.file;
    const parts = [this.data.caseId, file.name, file.size, file.lastModified, this.data.sha256];
    return STORAGE_PREFIX + parts.join(":");
  }

  remembered() {
    try {
      const url = window.localStorage.getItem(this.storageKey());
      return url === null ? null : this.checkedLocation(url);
    } catch {
      return null;
    }
  }

  remember(url) {
    try {
      window.localStorage.setItem(this.storageKey(), url);
    } catch {
      // Without storage a reload starts the upload again; nothing else changes.
    }
  }

  forget() {
    if (this.file === null) {
      return;
    }
    try {
      window.localStorage.removeItem(this.storageKey());
    } catch {
      // Nothing was stored.
    }
  }

  uploaded() {
    return `${formatSize(this.offset)} of ${formatSize(this.file.size)} uploaded.`;
  }
}

function createRefusal(status) {
  if (status === 403) {
    return "Only a seizing officer on this case can upload evidence to it.";
  }
  if (status === 400) {
    return "eviSeal can't use this file name or hash. Check the SHA-256, rename the file if " +
      "needed, and choose it again.";
  }
  if (status === 413) {
    return "The file is larger than eviSeal accepts for one item.";
  }
  if (status === 507) {
    return "The server has no room for this file right now. Tell your case administrator.";
  }
  return "eviSeal could not start the upload. Try again in a moment.";
}

function chunkRefusal(status) {
  if (status === 403) {
    return "You can no longer upload to this case.";
  }
  if (status === 413) {
    return "The backend refused a part of the file as too large. Tell your case administrator.";
  }
  return "The upload stopped because the backend refused it. Cancel it and try again.";
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function base64(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

// Same wording as ui.format_size on the Python side.
function formatSize(size) {
  if (size < 1024) {
    return size === 1 ? "1 byte" : `${size} bytes`;
  }
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const text = value < 10 ? value.toFixed(1).replace(/\.0$/, "") : String(Math.round(value));
  return `${text} ${units[unit]}`;
}

function wait(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
