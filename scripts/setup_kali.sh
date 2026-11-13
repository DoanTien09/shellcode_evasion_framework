#!/bin/bash
set -e

echo "[*] Installing system packages (MinGW, YARA, Build Tools)..."
sudo apt update
sudo apt install -y mingw-w64 build-essential libyara-dev python3-dev python3-venv

echo "[*] Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

echo "[*] Installing Python libraries..."
pip install --upgrade pip
pip install -r requirements.txt

echo "[*] Checking MinGW compiler..."
x86_64-w64-mingw32-gcc --version

echo "[+] Installation complete! Run 'source venv/bin/activate' to activate the environment."