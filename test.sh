#!/bin/bash

LOG_DIR="./valgrind_logs"

# Create log directory if it doesn't exist
mkdir -p "$LOG_DIR"

# Clear any previous log files
rm -f "$LOG_DIR"/*

./ibmtpm1682/src/tpm_server -rm &> "$LOG_DIR/tpm_server.log" &
sleep 1


log_file="$LOG_DIR/daa_valgrind.log"
binary="./build/daa"

echo "Running Valgrind on $binary..."

# Run Valgrind with specified options, save output to log file
valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes \
            --verbose "$binary" 2321 &> "$log_file"

# Check if any errors were reported
if grep -q "ERROR SUMMARY: [^0]" "$log_file"; then
    echo "Valgrind reported errors for daa (see $log_file)"
else
    echo "No errors detected for daa."
fi


echo "Valgrind checks completed. Logs are saved in $LOG_DIR."


ps aux | grep tpm_server | grep -v grep | awk '{print $2}' | xargs kill -9
echo "Killed tpm_server process."
