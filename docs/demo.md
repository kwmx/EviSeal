# Running the demo

This guide starts the eviSeal pilot on your own computer and walks you through a short demonstration. It uses test data only: four made-up accounts, one case, and public or synthetic disk images. Never use it with real evidence.

## What you need

- Docker Desktop (Windows, macOS) or Docker Engine (Linux), running.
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

The **Evidence** screen only says whether an image was indexed. To see the files eviSeal listed inside each one, run:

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

## If something goes wrong

- **Port 8000 or 8501 is in use.** Another program is using it. Stop that program, or stop an earlier demo with `docker compose down`.
- **The download from NIST fails.** Run `python scripts/demo_setup.py --no-images` to set up everything except the images, and try again later.
- **A password doesn't work.** After `docker compose down -v`, the old passwords are gone. Run the script again and use the new ones in `var/demo/accounts.md`.
- **The script stops with an error.** It names the step that failed. Fix that, then run it again; it carries on from where it was.
