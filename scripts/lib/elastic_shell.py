"""A shell function for scripts that query Elasticsearch from inside its pod.

es_curl runs curl as the Elasticsearch superuser with the password in a curl
config read from a pipe (curl -K /dev/fd/3), never in an argument: a process's
arguments are in the process list every user of the server can read. Written
in plain POSIX shell (no sed or base64), so it runs in the image's /bin/sh
(BusyBox ash or dash); quotes and backslashes in the password are escaped for
curl's config syntax. Prepend ES_CURL to a script and call es_curl like curl.
"""

ES_CURL = r'''es_curl() {
  es_rest="$ELASTIC_PASSWORD" es_quoted=""
  while [ -n "$es_rest" ]; do
    es_char="${es_rest%"${es_rest#?}"}"
    es_rest="${es_rest#?}"
    case "$es_char" in \\|\") es_quoted="$es_quoted\\$es_char" ;; *) es_quoted="$es_quoted$es_char" ;; esac
  done
  curl -K /dev/fd/3 "$@" 3<<ES_CURL_CONFIG
user = "elastic:$es_quoted"
ES_CURL_CONFIG
}
'''

# The same for any account: curl_as USER PASSWORD CURL-ARGUMENTS..., used by the
# jobs that sign in as a writer or the Kibana bootstrap account.
CURL_AS = r'''curl_as() {
  ca_rest="$1:$2" ca_quoted=""
  shift 2
  while [ -n "$ca_rest" ]; do
    ca_char="${ca_rest%"${ca_rest#?}"}"
    ca_rest="${ca_rest#?}"
    case "$ca_char" in \\|\") ca_quoted="$ca_quoted\\$ca_char" ;; *) ca_quoted="$ca_quoted$ca_char" ;; esac
  done
  curl -K /dev/fd/3 "$@" 3<<CURL_AS_CONFIG
user = "$ca_quoted"
CURL_AS_CONFIG
}
'''
