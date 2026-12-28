#!/bin/sh
# Linux PC only. usage: tools/run.sh /path/to/zanthp.exe
set -e
python3 tools/analyze.py "$1" build
python3 tools/translate.py "$1" build/functions.json generated
make
./build/host "$1"
