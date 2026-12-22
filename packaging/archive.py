#!/usr/bin/env python3
"""Writes a .tar.gz or .zip archive whose bytes depend only on its content.

    archive.py OUTPUT TOP SOURCE[=NAME] ...

Every SOURCE goes into the directory TOP inside the archive, under NAME, or
under its own file name. A SOURCE that is a directory is added with
everything in it. Entries are sorted, owners are 0, and every time is
SOURCE_DATE_EPOCH (default 0), so the same input gives the same archive on
any machine. The format follows the ending of OUTPUT.
"""

import gzip
import io
import os
import stat
import sys
import tarfile
import time
import zipfile


def collect(top, sources):
    """Returns sorted (name, path, executable) for every file."""
    entries = {}
    for source in sources:
        path, _, name = source.partition("=")
        name = name or os.path.basename(path.rstrip("/"))
        if os.path.isdir(path):
            for base, _, files in os.walk(path):
                for file in files:
                    full = os.path.join(base, file)
                    inside = os.path.relpath(full, path).replace(os.sep, "/")
                    entries[f"{top}/{name}/{inside}"] = full
        elif os.path.isfile(path):
            entries[f"{top}/{name}"] = path
        else:
            sys.exit(f"archive.py: no such file: {path}")
    for name, path in sorted(entries.items()):
        # Windows has no executable bit, so there the ending decides.
        executable = bool(os.stat(path).st_mode & stat.S_IXUSR) if os.name != "nt" else name.endswith(".exe")
        yield name, path, executable


def write_tar_gz(output, entries, epoch):
    with open(output, "wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch) as zipped:
            with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for name, path, executable in entries:
                    with open(path, "rb") as file:
                        data = file.read()
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = epoch
                    info.mode = 0o755 if executable else 0o644
                    tar.addfile(info, io.BytesIO(data))


def write_zip(output, entries, epoch):
    # A zip archive cannot hold a time before 1980.
    when = time.gmtime(max(epoch, 315532800))[:6]
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path, executable in entries:
            info = zipfile.ZipInfo(name, when)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
            with open(path, "rb") as file:
                archive.writestr(info, file.read())


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    output, top, sources = sys.argv[1], sys.argv[2], sys.argv[3:]
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    entries = list(collect(top, sources))
    if output.endswith(".tar.gz"):
        write_tar_gz(output, entries, epoch)
    elif output.endswith(".zip"):
        write_zip(output, entries, epoch)
    else:
        sys.exit(f"archive.py: {output}: the name must end in .tar.gz or .zip")


if __name__ == "__main__":
    main()
