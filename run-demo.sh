#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
./build.sh
java -cp out aes.AesCli kat
java -cp out aes.ModeDemo | tee examples/mode-demo-output.txt
java -cp out aes.AvalancheDemo 2048 42
python3 examples/make_preview.py
