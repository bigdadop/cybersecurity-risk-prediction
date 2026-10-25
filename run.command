#!/bin/bash
# run.command - double-click this file in Finder to start the project on macOS.
# It opens Terminal and runs run.sh (see that file and README.md). Stop with Ctrl+C.
#
# If macOS refuses to open it:
#   * "permission denied":  in Terminal run   chmod +x run.command run.sh
#   * "cannot be opened because it is from an unidentified developer":
#     right-click the file > Open > Open (needed once), or run
#     xattr -d com.apple.quarantine run.command
cd "$(dirname "$0")" || exit 1
bash ./run.sh "$@"
status=$?
if [ "$status" -ne 0 ] && [ "$status" -ne 130 ]; then
    echo
    read -r -p "The launcher stopped with an error (exit code $status). Press Enter to close this window..." _
fi
exit "$status"
