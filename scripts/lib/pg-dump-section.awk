# Prints one database's section of a pg_dumpall script (from its
# `-- Database "NAME" dump` header to the next database's), so that database
# alone can be restored. With rename=NEW, the database-level statements
# (CREATE, ALTER, COMMENT ON, SECURITY LABEL, GRANT, REVOKE ... DATABASE and
# \connect) name NEW instead; rows inside COPY blocks are never changed.
#
#   gzip -dc postgresql-<time>.sql.gz | awk -v database=NAME [-v rename=NEW] -f pg-dump-section.awk
#   gzip -dc postgresql-<time>.sql.gz | awk -v list=1 -f pg-dump-section.awk    (the databases it holds)
#
# Exits 3 when the dump has no such database, and 4 when it ends inside the
# section (a dump cut short), so a partial restore is never taken as whole. It
# stops reading at the section's end. NAME and NEW are plain
# identifiers ([a-z_][a-z0-9_]*), which pg_dump writes unquoted.
BEGIN {
    if (list) {
        header = ""
    } else if (database !~ /^[a-z_][a-z0-9_]*$/ || (rename != "" && rename !~ /^[a-z_][a-z0-9_]*$/)) {
        print "pg-dump-section: database names must be plain lower-case identifiers" > "/dev/stderr"
        invalid = 1
        exit 2
    }
    header = "-- Database \"" database "\" dump"
}

function renamed(line,    rest, out, at, after) {
    # Each " DATABASE NAME" followed by a space or ";" (quoted or not).
    out = ""
    rest = line
    while (match(rest, / DATABASE "?[a-z_][a-z0-9_]*"?[ ;]/)) {
        token = substr(rest, RSTART + 10, RLENGTH - 11)
        after = substr(rest, RSTART + RLENGTH - 1, 1)
        gsub(/"/, "", token)
        if (token == database) {
            out = out substr(rest, 1, RSTART - 1) " DATABASE " rename after
        } else {
            out = out substr(rest, 1, RSTART + RLENGTH - 1)
        }
        rest = substr(rest, RSTART + RLENGTH)
    }
    return out rest
}

# Table rows can hold any text, headers included: COPY blocks are skipped whole,
# in every database's section.
copying {
    if (inside) print
    if ($0 == "\\.") copying = 0
    next
}

!inside {
    if (!list && $0 == header) {
        inside = 1
        found = 1
        print
    } else if ($0 ~ /^COPY .* FROM stdin;$/) {
        copying = 1
    } else if (list && $0 ~ /^-- Database ".*" dump$/) {
        name = substr($0, 14, length($0) - 19)
        if (name !~ /^(template[01]|postgres)$/) print name
    }
    next
}

$0 ~ /^-- Database "/ || $0 == "-- PostgreSQL database cluster dump complete" {
    ended = 1
    exit 0
}

{
    if ($0 ~ /^COPY .* FROM stdin;$/) copying = 1
    if (rename != "") {
        if ($0 == "\\connect " database || $0 == "\\connect \"" database "\"") {
            $0 = "\\connect " rename
        } else if ($0 ~ /^\\connect -reuse-previous=on "dbname='/) {
            sub("dbname='" database "'", "dbname='" rename "'")
        } else if ($0 ~ /^(CREATE|ALTER|COMMENT ON|SECURITY LABEL|GRANT|REVOKE) /) {
            $0 = renamed($0)
        }
    }
    print
}

END {
    if (invalid) exit 2
    if (list) exit 0
    if (!found) exit 3
    if (!ended) exit 4
}
