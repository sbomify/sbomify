"""Shared limit for the Markdown editor and the notes it submits."""

MAX_NOTE_LENGTH = 100_000
NOTE_TOO_LONG = f"Shorten the note to {MAX_NOTE_LENGTH:,} characters or fewer."


def note_too_long(text: str) -> bool:
    # Native form submissions encode line breaks as CRLF, unlike preview requests.
    return len(text.replace("\r\n", "\n")) > MAX_NOTE_LENGTH
