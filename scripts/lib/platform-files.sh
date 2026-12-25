# shellcheck shell=bash
# The files the platform installs on a host, recorded so the weekly AIDE check can
# tell them from changes nobody made through the platform (swirl-cloud-aide-metrics
# in scripts/lib/host-baseline.sh counts them apart, as it does package updates).
# A path exclusion would hide exactly where persistence is planted; a record only
# covers a file while it still holds what the platform wrote.
#
# The manifest is root-only, in a folder of its own that the sandboxed seal and
# pack services may write (ReadWritePaths) without the rest of /var/lib/swirl-cloud;
# one path a line, tab-separated:
#   file <sha256> <mode:uid:gid> <recorded epoch> <path>
#   dir - <mode:uid:gid> <epoch> <path>
#   link <target> - <epoch> <path>
#   removed - - <epoch> <path>     (a path the platform deleted)
PLATFORM_FILES_MANIFEST="${SWIRL_PLATFORM_FILES:-/var/lib/swirl-cloud/platform-files.d/manifest}"

# shellcheck disable=SC2016
PLATFORM_FILES_RECORDER='
import fcntl, hashlib, os, stat, sys, tempfile, time

manifest = sys.argv[2]
if os.path.islink(manifest):
    raise SystemExit("Refusing symlinked platform-files manifest: " + manifest)
now = str(int(time.time()))
folder = os.path.dirname(manifest)
os.makedirs(folder, mode=0o700, exist_ok=True)
with open(manifest + ".lock", "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    records = {}
    try:
        with open(manifest) as handle:
            for line in handle:
                fields = line.rstrip("\n").split("\t", 4)
                if len(fields) == 5:
                    records[fields[4]] = fields[:4]
    except FileNotFoundError:
        pass


    def owner(info):
        return "%o:%d:%d" % (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)


    def digest(path):
        sha = hashlib.sha256()
        with open(path, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                sha.update(block)
        return sha.hexdigest()


    def record(path):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            records[path] = ["link", os.readlink(path), "-", now]
        elif stat.S_ISDIR(info.st_mode):
            records[path] = ["dir", "-", owner(info), now]
        elif stat.S_ISREG(info.st_mode):
            records[path] = ["file", digest(path), owner(info), now]


    whole_trees = sys.argv[1] == "tree"
    for argument in sys.argv[3:]:
        path = os.path.normpath(os.path.abspath(argument))
        if not os.path.lexists(path):
            if path in records:
                records[path] = ["removed", "-", "-", now]
            continue
        record(path)
        if whole_trees and os.path.isdir(path) and not os.path.islink(path):
            # A whole tree: every file and folder in it, and what it no longer holds.
            present = set()
            for root, folders, files in os.walk(path):
                for name in folders + files:
                    present.add(os.path.join(root, name))
                    record(os.path.join(root, name))
            prefix = path.rstrip("/") + "/"
            for known in [p for p in records if p.startswith(prefix) and p not in present and records[p][0] != "removed"]:
                records[known] = ["removed", "-", "-", now]
    descriptor, temporary = tempfile.mkstemp(prefix=".platform-files.", dir=folder)
    try:
        with os.fdopen(descriptor, "w") as handle:
            for path in sorted(records):
                handle.write("\t".join(records[path] + [path]) + "\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, manifest)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
'

# record_platform_files PATH...: records each path as the platform left it just now:
# a file's content, mode and owner, a folder's mode and owner (not what it holds), a
# link's target, or a path deleted. A failure warns and returns 0: the record serves
# the integrity report, not the change.
record_platform_files() {
    _record_platform_paths path "$@"
}

# record_platform_tree DIR...: records a folder the platform owns whole: every file
# and folder in it, and, as removed, what it held when last recorded and no longer does.
record_platform_tree() {
    _record_platform_paths tree "$@"
}

_record_platform_paths() {
    (( $# > 1 )) || return 0
    local -a run=()
    (( EUID == 0 )) || run=(sudo)
    if ! "${run[@]}" python3 -c "$PLATFORM_FILES_RECORDER" "$1" "$PLATFORM_FILES_MANIFEST" "${@:2}"; then
        echo "[WARN] Could not record platform files for the integrity check: ${*:2}" >&2
    fi
}
