import grp
import os
import pwd
import stat
import sys
from contextlib import ExitStack

uid = pwd.getpwnam("wazuh").pw_uid
gid = grp.getgrnam("wazuh").gr_gid

# Walk the writable tree without following symlinks. Check and change the
# same inode, even if an entry is replaced during startup.
for directory, journal in (("syscollector", "local.db-journal"), ("fim", "fim.db-journal")):
    with ExitStack() as stack:
        parent = None
        try:
            for component in (sys.argv[1], "queue", directory, "db"):
                parent = os.open(component, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                stack.callback(os.close, parent)
            fd = os.open(journal, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
        except FileNotFoundError:
            continue
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink) != (0, gid, 0o640, 1):
            continue
        os.chown(f"/proc/self/fd/{fd}", uid, gid)
        print(f"Migrated ownership of {directory}/db/{journal}")
