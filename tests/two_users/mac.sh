#!/bin/sh
# The send door with two real macOS users, on a machine you can throw away (it needs sudo and adds a user).
# Our CI runs it on a macOS runner. Nothing is sent: `fake-send` appends to a file, and Messages is only
# asked for its name, to see whether a user who isn't signed in at the screen can drive it at all.
set -eu
SRC=$(cd "$(dirname "$0")/../.." && pwd); D=gkdoor; S=/var/send-door; R=/var/run/send-door
PY=$(python3 -c 'import sys; print(sys.executable)')
sudo sysadminctl -addUser $D -password "$(uuidgen)" -home /Users/$D >/dev/null 2>&1 || true
id $D >/dev/null
sudo mkdir -p /opt/gk && sudo cp -R "$SRC/gatekeeper" "$SRC/send_door" /opt/gk/ && sudo chown -R root:wheel /opt/gk && sudo chmod -R a+rX,go-w /opt/gk
sudo dseditgroup -o create asksend 2>/dev/null || true
sudo dseditgroup -o edit -a "$(id -un)" -t user asksend; sudo dseditgroup -o edit -a $D -t user asksend
sudo install -d -o $D -m 700 $S; sudo install -d -o $D -g asksend -m 750 $R
touch /tmp/delivered && chmod 666 /tmp/delivered
printf '#!/bin/sh\n[ -r %s/login ] || exit 1\ncat >> /tmp/delivered; echo >> /tmp/delivered\n' $S | sudo tee /usr/local/bin/fake-send >/dev/null
printf '#!/bin/sh\ncat >> %s/told-owner\n' $S | sudo tee /usr/local/bin/tell-owner >/dev/null
sudo chmod 755 /usr/local/bin/fake-send /usr/local/bin/tell-owner
echo made-up-login | sudo -u $D tee $S/login >/dev/null; sudo chmod 600 $S/login
printf '{"socket":"%s/door.sock","state_dir":"%s","senders":{"sms":["/usr/local/bin/fake-send"]},"notify":["/usr/local/bin/tell-owner"],"timezone":"UTC","start":"00:00","end":"23:59"}' $R $S | sudo -u $D tee $S/door.json >/dev/null
sudo chmod 600 $S/door.json
printf 'import sys\nsys.dont_write_bytecode = True\nsys.path.insert(0, "/opt/gk")\nfrom send_door.door import main\nsys.exit(main(sys.argv[1:]))\n' | sudo tee /opt/send_door.py >/dev/null
door() { (cd / && sudo -u $D env -i PATH=/usr/bin:/bin HOME=/Users/$D "$PY" -I /opt/send_door.py "$@"); }
door serve $S/door.json & sleep 3
bad=0; count() { wc -l < /tmp/delivered | tr -d ' '; }
echo '{"to":"x","text":"hi"}' | /usr/local/bin/fake-send 2>/dev/null || true
cat $S/login $S/sign.key $S/told-owner 2>/dev/null && { echo "FAIL: the agent's user read the door's files"; bad=1; }
[ "$(count)" = 0 ] && echo "a script with no login: nothing sent" || { echo "FAIL: sent without the login"; bad=1; }
# The new group counts from the next login, so ask in a fresh process that has it.
ask() { printf '%s' "$1" | sudo -u "$(id -un)" "$PY" -I /opt/send_door.py ask $R/door.sock sms +15555550100; }
ask "Your table is ready."
door answer $S/door.json yes "$(sudo sed -n 's/^send yes \([0-9A-Z]\{8\}\)$/\1/p' $S/told-owner | tail -1)"
ask "Your table is ready!"; ask "Your table is ready."; ask "Your table is ready."
[ "$(count)" = 1 ] && echo "the owner's yes: sent once" || { echo "FAIL: $(count) sent"; bad=1; }
door receipts $S/door.json
echo "--- can that user drive Messages without being signed in at the screen? (asks for its name only)"
sudo -u $D perl -e 'alarm 25; exec @ARGV' osascript -e 'tell application "Messages" to get name of every account' 2>&1 | sed 's/^/  /' || true
echo "  (whatever it says above is the finding; the door is not failed for it)"
[ $bad = 0 ] && echo PASS || { echo FAILED; exit 1; }
