#!/bin/sh
# Opens Terminal and runs the vpnsplit binary that sits next to this launcher.
# The menu needs administrator rights to change routes, so Terminal asks for
# the password with sudo. The icon of the application is what the user opened.
set -eu
dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
bin="$dir/vpnsplit-bin"
if [ ! -x "$bin" ]; then
	osascript -e 'display alert "vpnsplit" message "The program file is missing from the application bundle."' >/dev/null
	exit 1
fi
exec osascript - "$bin" <<'EOF'
on run argv
	set bin to item 1 of argv
	tell application "Terminal"
		activate
		do script "exec sudo " & quoted form of bin
	end tell
end run
EOF
