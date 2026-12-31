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
            GTK_A11Y=test GDK_BACKEND=x11 dbus-run-session -- timeout 70 xvfb-run -a /qa/gtk-tests \
            --ignored --test-threads=1 session_survives_the_window
        echo "PASS: GTK X11 $locale session"
    done
fi
if command -v weston >/dev/null; then
    LANGUAGE=ru GDK_BACKEND=wayland dbus-run-session -- timeout 45 \
        weston --no-config --backend=headless --renderer=pixman --idle-time=0 \
        --width=980 --height=700 -- flow --smoke-test
    if [[ -x /qa/gtk-tests ]]; then
        for scale in 1 2; do
            locale=en
            if [[ "$scale" == 2 ]]; then locale=ru; fi
            fresh=$(mktemp -d "$XDG_RUNTIME_DIR/wayland-XXXXXX")
            LANGUAGE="$locale" XDG_RUNTIME_DIR="$fresh" XDG_STATE_HOME="$fresh/state" \
                GTK_A11Y=test GDK_BACKEND=wayland dbus-run-session -- timeout 90 \
                weston --no-config --backend=headless --renderer=pixman --idle-time=0 \
                --width=1920 --height=1440 --scale="$scale" -- \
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
        LANGUAGE="$locale" dbus-run-session -- timeout 85 xvfb-run -a \
            python3 -B "$(dirname "$0")/accessibility.py"
    done
fi
echo "PASS: native desktop"
