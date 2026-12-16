"""Safeguards: confirm gate and backup-before-write.

PLAN_AND_SECURITY.md section 4 and Rule #2 (AGENTS.md): before any write the
server must Read first and check the copy is not an 8-byte erased blob; a
write is refused if the backup did not happen or came back empty/erased.
"""
import datetime
import os

from gcu_mcp import commands


class GuardError(Exception):
    """A safeguard refused the operation."""


# The erased-flash signature on this unit: a segment read as 8 x 0xFF
# carries no configuration (segments 1..5,7 read exactly this on 06.12).
# Used by erase_config to decide "nothing to back up".
ERASED_BLOB = b"\xff" * 8


def require_confirm(confirm: bool, action: str) -> None:
    """Write operations only proceed with an explicit confirm=True."""
    if not confirm:
        raise GuardError("%s refused: write operations require confirm=True"
                         % action)


def write_backup(backup_dir: str, segment: int, data: bytes,
                 stamp: str | None = None) -> str:
    """Save the pre-write copy to a dated file; return its path.

    Refuses blobs shorter than 16 bytes: on this unit an 8-byte payload is the
    erased-flash signature (segments 1..5,7 read 8 x 0xFF on 06.12), i.e. not
    a backup of anything (Rule #2).

    The file name carries microseconds and is created with O_EXCL, so two
    backups of the same segment never destroy each other; the content is
    fsync'ed so a power loss cannot leave an empty "backup".
    """
    if len(data) < 16:
        raise GuardError(
            "backup refused: got %d bytes; an 8-byte erased blob is not a "
            "backup (Rule #2)" % len(data))
    if stamp is None:
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    os.makedirs(backup_dir, exist_ok=True)
    for attempt in range(100):
        suffix = "" if attempt == 0 else ".%d" % attempt
        path = os.path.join(backup_dir, "seg%02d_%s%s.bin" % (segment, stamp, suffix))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        return path
    raise GuardError("cannot create a unique backup file in %s" % backup_dir)


def assert_not_blacklisted(field: int) -> None:
    """Refuse any command field from COMMAND_BLACKLIST (PLAN section 3)."""
    if field in commands.COMMAND_BLACKLIST:
        raise GuardError("command field %d is blacklisted - it must not exist "
                         "in the server at all (PLAN_AND_SECURITY.md section 3)"
                         % field)