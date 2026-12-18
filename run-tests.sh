#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p out
javac -d out src/main/java/aes/*.java src/test/java/aes/*.java
java -cp out aes.AesTest
