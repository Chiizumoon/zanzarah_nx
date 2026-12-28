#!/bin/sh
# Rebuild and run, adding missed entry points to host/entries.txt. usage: tools/discover.sh zanthp.exe [rounds]
for i in $(seq 1 ${2:-3}); do
  python3 tools/translate.py "$1" build/functions.json generated > build/translate.log || exit 1
  make -s || exit 1
  timeout 30 ./build/host "$1" > build/run.log; echo "round $i rc=$?"; last=$(tail -1 build/run.log); echo "$last"
  a=$(echo "$last" | sed -n 's/.*\(unknown address\|trap at\) \([0-9a-f]\{8\}\).*/\2/p')
  [ -z "$a" ] && break
  grep -qx "$a" host/entries.txt && break
  echo "$a" >> host/entries.txt
done
