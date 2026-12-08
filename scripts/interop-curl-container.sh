#!/usr/bin/env bash
# Host networking preserves the TCP/UDP path used by shb, including HTTP/3.
exec docker run --rm --network host "${INTEROP_CURL_IMAGE:-shb-interop-curl:local}" "$@"
