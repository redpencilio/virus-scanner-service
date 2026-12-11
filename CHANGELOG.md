# Changelog
## Unreleased
- Stream files to clamd instead of letting clamd read them. clamd no
  longer needs read access to the files, so it does not have to run as
  `root`.
- Configurable file types (`VIRUS_SCANNER_FILE_TYPES`).
- Scan files without a malware-analysis on request
  (`POST /scan-unscanned`), optionally only files created since a date
  (`VIRUS_SCANNER_SCAN_UNSCANNED_SINCE`).
- Configurable clamd scan limits (`VIRUS_SCANNER_MAX_FILE_SIZE`,
  `VIRUS_SCANNER_MAX_SCAN_SIZE`).
- Store the names of detected malware as `stix:result_name`.
- Files exceeding the clamd scan limits get result `unknown` instead of
  `malicious`.
- Detect in which graphs a malware-analysis was stored independent of
  the triplestore's response format.
- Update clamscan to 2.4.0.

## 0.1.0 (2024-01-19)
Initial release.
