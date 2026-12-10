import { parseDate, parseList, parsePositiveInt } from './lib/utils';

export const LOG_INCOMING_DELTA =
  process.env.LOG_INCOMING_DELTA === 'true' || false;
export const LOG_INCOMING_SCAN_REQUESTS =
  process.env.LOG_INCOMING_SCAN_REQUESTS === 'true' || false;

// Resource types (class IRIs) that are considered to be files.
const configuredFileTypes = parseList(process.env.VIRUS_SCANNER_FILE_TYPES);
export const FILE_TYPES = configuredFileTypes.length
  ? configuredFileTypes
  : ['http://www.semanticdesktop.org/ontologies/2007/03/22/nfo#FileDataObject'];

// Max time (ms) to wait for clamd while connecting and scanning.
export const CLAMD_TIMEOUT = parsePositiveInt(
  process.env.VIRUS_SCANNER_CLAMD_TIMEOUT,
  180000,
);

// Scanning of files that have no malware-analysis yet (POST /scan-unscanned).
// Graphs to look for unscanned files in. Empty means all graphs.
export const SCAN_UNSCANNED_GRAPHS = parseList(
  process.env.VIRUS_SCANNER_SCAN_UNSCANNED_GRAPHS,
);
// Only look for unscanned files created (dct:created) on or after this
// date, written as day-month-year (e.g. "14-04-2026"). Not set means files
// of any age.
export const SCAN_UNSCANNED_SINCE = parseDate(
  process.env.VIRUS_SCANNER_SCAN_UNSCANNED_SINCE,
);

// TODO: MALWARE_ANALYSIS_RESOURCE_BASE
// TODO: VIRUS_SCANNER_CLAMD_DEBUG to set /etc/clamav/clamd.conf Debug.
// TODO: VIRUS_SCANNER_CLAMSCANJS_DEBUGMODE to set ClamScan.debugMode.
