#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
javac -d out src/main/java/aes/*.java examples/AvalancheDemo.java examples/ModeDemo.java
echo "built -> out/ (run: java -cp out aes.AesCli kat)"
