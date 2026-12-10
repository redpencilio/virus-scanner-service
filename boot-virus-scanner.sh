#!/bin/bash

node -e "let pjson = require('./app/package.json'); console.log(pjson.name + ' ' + pjson.version)"

CLAMD_CONF="/etc/clamav/clamd.conf"

# Sets an option in clamd.conf, replacing an earlier value if present.
set_clamd_option() {
  local option="$1"
  local value="$2"
  if grep -q "^$option\b" "$CLAMD_CONF"; then
    sed --in-place -e "s/^$option\b.*/$option $value/" "$CLAMD_CONF"
  else
    echo "$option $value" >> "$CLAMD_CONF"
  fi
}

if [[ $VIRUS_SCANNER_CLAMD_USER ]]; then
  echo "VIRUS_SCANNER_CLAMD_USER: $VIRUS_SCANNER_CLAMD_USER"
  CLAMD_USER="$VIRUS_SCANNER_CLAMD_USER"
else
  echo "VIRUS_SCANNER_CLAMD_USER empty or not set. Using ClamAV default."
  CLAMD_USER="clamav"
fi

echo "Setting clamd user to $CLAMD_USER"
debconf-set-selections <<< "clamav-daemon clamav-daemon/User string $CLAMD_USER"
# > Just running dpkg-reconfigure clamav-daemon won't reset
# > /etc/clamav/clamd.conf to a debconf generated configuration file.
# -- /usr/share/doc/clamav-daemon/README.Debian.gz  (1.0.3)
set_clamd_option "User" "$CLAMD_USER"
DEBIAN_FRONTEND=noninteractive dpkg-reconfigure clamav-daemon

if [[ $VIRUS_SCANNER_MAX_FILE_SIZE ]]; then
  echo "VIRUS_SCANNER_MAX_FILE_SIZE: $VIRUS_SCANNER_MAX_FILE_SIZE"
  # Files are streamed to clamd, so the stream limit must allow them too.
  set_clamd_option "MaxFileSize" "$VIRUS_SCANNER_MAX_FILE_SIZE"
  set_clamd_option "StreamMaxLength" "$VIRUS_SCANNER_MAX_FILE_SIZE"
fi
if [[ $VIRUS_SCANNER_MAX_SCAN_SIZE ]]; then
  echo "VIRUS_SCANNER_MAX_SCAN_SIZE: $VIRUS_SCANNER_MAX_SCAN_SIZE"
  set_clamd_option "MaxScanSize" "$VIRUS_SCANNER_MAX_SCAN_SIZE"
fi

# Wait for complete signature database before starting clamd.
echo "Initial run of freshclam"
freshclam

echo "(Re)starting clamav-daemon/clamd"
service clamav-daemon restart

echo "(Re)starting freshclam daemon"
service clamav-freshclam restart

echo "Starting boot.sh"
bash boot.sh
