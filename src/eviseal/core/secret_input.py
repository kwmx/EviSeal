"""Read a secret (a key passphrase or an account password) without exposing it.

Secrets come from a file, an environment variable or a terminal prompt, in that
order. A file suits Docker secrets and scripts; the prompt suits people.
Secrets are never taken as command-line arguments, which would expose them in
shell history and the process list.

eviseal.core.keys.read_passphrase and the eviseal-server account commands both
read secrets through this module.

Owner: Faisal Alhisan (@kwmx), tasks FAI-1 and FAI-3
Design: docs/security.md (keys and secrets, authentication)
"""

import getpass
import os
from pathlib import Path
from typing import Final

from eviseal.core.errors import InvalidRequestError, TooLargeError, UnsafeInputError
from eviseal.core.files import read_limited

# Longest secret file read, so a wrong path such as /dev/zero cannot hang.
MAX_SECRET_FILE_BYTES: Final = 4096


def read_secret(
    source_file: Path | None = None,
    *,
    env_var: str | None = None,
    confirm: bool = False,
    label: str = "passphrase",
) -> bytes:
    """Get a secret from a file, an environment variable or a prompt.

    One trailing newline is removed from a file.

    Args:
        source_file: File holding the secret, or None.
        env_var: Environment variable to read when no file is given, or None.
        confirm: When prompting, ask twice and require both entries to match.
        label: What the secret is, used in the prompt and in error messages,
            for example "key passphrase" or "password".

    Raises:
        InvalidRequestError: If the file cannot be read or is too large, the
            secret is empty, the two prompted entries differ, or a prompt is
            needed but there is no terminal and no input.
    """
    if source_file is not None:
        try:
            raw = read_limited(source_file, MAX_SECRET_FILE_BYTES)
        except TooLargeError as exc:
            raise InvalidRequestError(f"{source_file} is too large to be a {label} file.") from exc
        except UnsafeInputError as exc:
            raise InvalidRequestError(f"Could not read the {label} file {source_file}.") from exc
        value = raw.removesuffix(b"\n").removesuffix(b"\r")
    elif env_var is not None and os.environ.get(env_var):
        value = os.environ[env_var].encode()
    else:
        value = _prompt(label, env_var=env_var, confirm=confirm)
    if not value:
        raise InvalidRequestError(f"The {label} is empty.")
    return value


def _prompt(label: str, *, env_var: str | None, confirm: bool) -> bytes:
    """Ask for the secret at the terminal, twice when ``confirm`` is set.

    With no terminal, getpass reads standard input instead, and raises EOFError
    when nothing is piped in: in a script, a scheduled job or a container
    started without a terminal. That ends in an InvalidRequestError that says
    how else to give the secret, instead of a traceback.

    Raises:
        InvalidRequestError: If there is no terminal and no input, or the two
            entries differ.
    """
    try:
        value = getpass.getpass(f"{label.capitalize()}: ").encode()
        if confirm and getpass.getpass(f"Repeat the {label}: ").encode() != value:
            raise InvalidRequestError(f"The two {label} entries do not match.")
    except EOFError as exc:
        other_way = f"set {env_var}" if env_var else f"give a {label} file"
        raise InvalidRequestError(
            f"No {label} was given and there is no terminal to ask for it. "
            f"Run the command in a terminal, or {other_way}."
        ) from exc
    return value
