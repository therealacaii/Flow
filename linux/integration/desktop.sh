#!/bin/bash
# Run inside an isolated container as an unprivileged user with a temporary home.
set -euo pipefail
test "$(id -u)" != 0
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
export GSETTINGS_BACKEND=memory GSK_RENDERER=cairo GTK_A11Y=none
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:?private runtime required}"
test "$(stat -c '%u:%a' "$XDG_RUNTIME_DIR")" = "$(id -u):700"
LANGUAGE=en GDK_BACKEND=x11 dbus-run-session -- timeout 45 xvfb-run -a flow --smoke-test
if [[ -x /qa/gtk-tests ]]; then
    for locale in en ru; do
        fresh=$(mktemp -d "$XDG_RUNTIME_DIR/ui-XXXXXX")
        printf 'GTK integration: X11 %s\n' "$locale"
        LANGUAGE="$locale" XDG_RUNTIME_DIR="$fresh" XDG_STATE_HOME="$fresh/state" \
            GTK_A11Y=test GDK_BACKEND=x11 dbus-run-session -- timeout 70 \
            xvfb-run -a -s "-screen 0 1280x1024x24" /qa/gtk-tests \
            --ignored --test-threads=1 session_survives_the_window
        echo "PASS: GTK X11 $locale session"
    done
fi
if command -v weston >/dev/null; then
    # Weston 13 does not accept a client command after "--". Launch the
    # compositor separately and propagate the client's real exit status.
    wayland() {
        local locale=$1 scale=$2 width=$3 height=$4 fresh
        shift 4
        fresh=$(mktemp -d "$XDG_RUNTIME_DIR/wayland-XXXXXX")
        LANGUAGE="$locale" XDG_RUNTIME_DIR="$fresh" XDG_STATE_HOME="$fresh/state" \
            GDK_BACKEND=wayland dbus-run-session -- timeout 90 bash -eu -c '
            weston --no-config --backend=headless --renderer=pixman --idle-time=0 \
                --socket=wayland-flow --width="$1" --height="$2" --scale="$3" &
            server=$!
            trap "kill $server 2>/dev/null || true; wait $server || true" EXIT
            shift 3
            export WAYLAND_DISPLAY=wayland-flow
            for _ in {1..200}; do
                kill -0 "$server"
                if [[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]]; then
                    "$@"
                    exit 0
                fi
                sleep 0.05
            done
            exit 1
        ' flow-wayland "$width" "$height" "$scale" "$@"
    }
    wayland ru 1 980 700 flow --smoke-test
    if [[ -x /qa/gtk-tests ]]; then
        for scale in 1 2; do
            locale=en
            if [[ "$scale" == 2 ]]; then locale=ru; fi
            GTK_A11Y="test" wayland "$locale" "$scale" 1920 1440 \
                /qa/gtk-tests --ignored --test-threads=1 session_survives_the_window
            echo "PASS: GTK Wayland $locale scale $scale session"
        done
    fi
fi
if command -v gnome-keyring-daemon >/dev/null; then
    dbus-run-session -- timeout 50 python3 -B "$(dirname "$0")/wallet.py"
fi
if [[ -x /qa/gtk-tests ]] && python3 -B -c 'import gi; gi.require_version("Atspi","2.0")' 2>/dev/null; then
    for locale in en ru; do
        LANGUAGE="$locale" dbus-run-session -- timeout 85 xvfb-run -a -s "-screen 0 1280x1024x24" \
            python3 -B "$(dirname "$0")/accessibility.py"
    done
fi
echo "PASS: native desktop"
