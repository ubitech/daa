#!/bin/bash
set -e  # Exit on error
set -u  # Treat unset variables as errors
set -o pipefail

# Save original directory
ORIG_DIR=$(pwd)

# === Step 1: Install required packages via APT ===
echo "[*] Installing dependencies..."
sudo apt update

sudo apt install -y \
    libssl-dev \
    gawk \
    automake \
    autoconf \
    libtool \
    pkg-config \
    cmake \
    build-essential \
    python3-jsonschema \
    python3-jinja2

# === Step 2: Build IBM TPM Simulator ===
echo "[*] Building IBM TPM in ibmtpm1682/src..."
cd ibmtpm1682/src
make

# === Step 3: Return and build your own project ===
echo "[*] Returning to project root and building..."
cd "$ORIG_DIR"

cmake -B build -S .
cmake --build build

echo "[✔] Build complete."
