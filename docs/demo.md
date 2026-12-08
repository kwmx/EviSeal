# Running the demo

This guide starts the eviSeal pilot on your own computer and walks you through a short demonstration. It uses test data only: four made-up accounts, one case, and public or synthetic disk images. Never use it with real evidence.

## What you need

- Docker Desktop (Windows, macOS) or Docker Engine (Linux), running. Without Docker, see [Without Docker](#without-docker) for a smaller demo.
- Python 3.12 or later, and Git.
- The project set up as in [docs/setup.md](setup.md), steps 1 to 3 of "First-time setup", with the virtual environment active.
- An internet connection the first time, to download a 2.2 MB test image from NIST.

## 1. Start the demo

From the repository root, run:

```bash
python scripts/demo_setup.py
```

The first run takes a few minutes while Docker builds the images. When it finishes, it prints `The demo is ready`.

The script:
- creates the settings file and the server's signing keys;
- starts the database, the backend and the web app;
- creates four accounts and a case called `case-demo-001`;
- registers two test disk images in the case.

Running it again is safe. It keeps everything that already exists.

On Linux, the first run stops after creating the keys and prints a `sudo chown` command. Run that command, then run the script again.

## 2. Sign in

Open http://localhost:8501 in your browser.

The passwords are in `var/demo/accounts.md`. The script never prints them, and Git ignores that file.

| Username | Role in the demo case | What they do |
| --- | --- | --- |
| `officer.one` | Seizing officer | Uploads and registers evidence |
| `investigator.one` | Investigator | Asks for copies and exports, then exports |
| `leader.one` | Team lead | Approves or refuses requests, and issues checkpoints |
| `admin` | Administrator | Manages users and cases. Sees no evidence. |

To switch person, sign out from the sidebar and sign in as someone else. A second browser, or a private window, lets you keep two people signed in at once.

## 3. Walk through the pilot

Each step names who to sign in as. Everything you do is signed into the case's custody log.

1. **See the evidence** (any team member). Open **Cases**, then `case-demo-001`, then **Evidence**. The two test images are already there, both marked **Indexed**. Seeing an item in this list doesn't let you open it; that needs an approved request.
2. **Register evidence** (`officer.one`). On **Evidence**, choose **Register evidence**. Select **Choose file**, pick `var/demo/images/try-me.ext4`, wait for the upload to finish, then select **Register evidence**. eviSeal hashes it, lists the files inside and shows its signed intake certificate.
3. **Ask for a copy** (`investigator.one`). On **Evidence**, under **Request a copy or an export**, choose an item and **Download a copy**, give a reason, and select **Send request**.
4. **Approve it** (`leader.one`). Open **Requests**, then **Waiting for you**. Select **Approve**, then **Approve and sign**. A team lead can't approve their own request.
5. **Download the copy** (`investigator.one`). Open **Requests**, then **Requests you made**. Select **Download copy**, then **Save the copy**. You get a separate working copy; the original never changes.
6. **Export to another team.** As `investigator.one`, request **Export to another team** for an item, and have `leader.one` approve it. Then, as `investigator.one`, open **Exports**, choose the item and the receiving team **Receiving lab**, and select **Build and sign the ZIP**. The page shows the ZIP's SHA-256 and offers **Download checkpoint file**.
7. **Read the custody log** (any team member). Open **Custody log** to see every step above as a signed entry. As `leader.one`, you can also **Issue checkpoint**.

## 4. See the files inside an image

The **Evidence** screen shows whether an image was indexed, and an image's item page adds its profile, the number of files listed and the Merkle root of the file list. The files themselves aren't shown to users in the pilot (`docs/decisions.md`, D12). To see the files eviSeal listed inside each image, run:

```bash
python scripts/show_inventory.py
```

For `try-me.ext4`, compare the output with `var/demo/images/try-me.expected.txt`. The two should match: 11 paths, including a hard link, two symbolic links and a name in Arabic. One file was deleted before the image was made, and eviSeal leaves it out.

Any file that isn't a raw ext4 image, such as a ZIP, is stored as **Not indexed**, with nothing listed inside.

## 5. Check an export as the receiving team (optional)

Exports go to a handoff folder inside the backend container. To copy them out, run:

```bash
docker compose cp backend:/var/lib/eviseal/handoff var/demo/handoff
```

The receiving team checks a ZIP with `eviseal verify`, using its own policy file, the server's public keys from `var/keys`, and the checkpoint file from step 6. [examples/README.md](../examples/README.md) explains the policy file.

## 6. Stop, restart or start over

To stop the demo and keep its data:

```bash
docker compose down
```

To start it again, run `python scripts/demo_setup.py`. The accounts, passwords and evidence are still there.

To delete everything and start fresh (the database, the evidence and the accounts), run:

```bash
docker compose down -v
```

Then run `python scripts/demo_setup.py` again. It makes new accounts with new passwords.

## Without Docker

Without Docker you can still run a smaller demo: the same accounts and case, on a local SQLite database. It differs from the full demo in three ways:

- No test images are registered for you. You register files by hand.
- An ext4 image is indexed only if The Sleuth Kit (`fls`, `icat`, `istat`) and e2fsprogs (`debugfs`) are installed and on your PATH, for example on Linux or in WSL. Without them, eviSeal still stores and certifies the image but marks it **Not indexed**.
- `scripts/show_inventory.py` reads through the Docker stack, so it doesn't work here.

To run it:

1. Create the server's signing keys and set the three key settings, as "Creating the server's signing keys" in [setup.md](setup.md) describes. In PowerShell, set the settings as that page shows.
2. Create the accounts and the case:

   ```bash
   python scripts/demo_setup.py --local
   ```

   The passwords go to `var/demo/accounts-local.md`.
3. In the same terminal, so the backend has the key settings, start it:

   ```bash
   eviseal-server serve
   ```

4. In a second terminal, with the virtual environment active, start the web app:

   ```bash
   streamlit run src/eviseal/frontend/app.py
   ```

5. Open http://localhost:8501 and follow step 3 above, using the passwords from `var/demo/accounts-local.md`. The evidence list starts empty, so register a file first.

To get a test image without Docker, download DFR-15 and extract its partition with `fixtures/dfr15.py`, as [fixtures/README.md](../fixtures/README.md) explains. This works on any system. Building `synthetic-8mib.ext4` or `try-me.ext4` needs `mkfs.ext4`, so it only works on Linux or in WSL:

```bash
python scripts/try_me_image.py var/demo/images
```

To start over, stop both programs, delete `var/eviseal.db`, `var/demo/accounts-local.md` and the `evidence`, `uploads`, `indexing`, `handoff` and `checkpoints` folders under `var`, then run step 2 again. Keep `var/keys`.

## If something goes wrong

- **Port 8000 or 8501 is in use.** Another program is using it. Stop that program, or stop an earlier demo with `docker compose down`.
- **The download from NIST fails.** Run `python scripts/demo_setup.py --no-images` to set up everything except the images, and try again later.
- **A password doesn't work.** After `docker compose down -v`, the old passwords are gone. Run the script again and use the new ones in `var/demo/accounts.md`.
- **The script stops with an error.** It names the step that failed. Fix that, then run it again; it carries on from where it was.
