#!/bin/sh
export SHB_GROUP_CAPTURE="$SHB_GROUP_DIR/$$.groups"
exec "$SHB_CAPTURE_BINARY" "$@"
