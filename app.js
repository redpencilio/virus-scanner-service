import { NamedNode, triple } from 'rdflib';
import bodyParser from 'body-parser';
import {
  CLAMD_TIMEOUT,
  FILE_TYPES,
  LOG_INCOMING_DELTA,
  LOG_INCOMING_SCAN_REQUESTS,
  SCAN_UNSCANNED_SINCE,
} from './config';
import { app, errorHandler } from 'mu';
import { Delta } from './lib/delta';
import {
  getPhysicalFileIRI,
  getUnscannedFileIRIs,
  storeMalwareAnalysis,
} from './lib/queries';
import { parseDate } from './lib/utils';
import { createReadStream, existsSync } from 'node:fs';
import NodeClam from 'clamscan';

const STIX_MALWARE_RESULT_OV = ['benign', 'suspicious', 'malicious', 'unknown'];

// Prefix of the virus names clamd reports when a file exceeds one of its scan
// limits (AlertExceedsMax). Such a file is not known to be malicious.
const CLAMAV_LIMITS_EXCEEDED_PREFIX = 'Heuristics.Limits.Exceeded';

let isScanningUnscannedFiles = false;

app.use(bodyParser.json({ limit: '50mb' }));

app.get('/', function (req, res) {
  res.send('Hello from virus-scanner-service');
});

app.post(
  '/delta',
  async function (req, res) {
    try {
      const body = req.body;
      if (LOG_INCOMING_DELTA) {
        console.log(`Receiving delta : ${JSON.stringify(body)}`);
      }

      const delta = new Delta(req.body);

      if (!delta.inserts.length) {
        console.log(
          'Delta does not contain any insertions. Nothing should happen.',
        );
        return res.status(204).send();
      }

      const filesInDelta = FILE_TYPES.flatMap((fileType) =>
        delta
          .getInsertsFor(
            triple(
              undefined,
              new NamedNode('http://www.w3.org/1999/02/22-rdf-syntax-ns#type'),
              new NamedNode(fileType),
            ),
          )
          .map((insert) => insert.subject.value),
      );

      const logicalFilesInDelta = filesInDelta.filter(
        (fileIRI) => !fileIRI.startsWith('share://'),
      );

      if (!logicalFilesInDelta.length) {
        console.log(
          'No inserts for logical files. Nothing should happen.',
        );
        return res.status(204).send();
      }

      res.status(202).send();

      const filesToScan = [...new Set(logicalFilesInDelta)]; //make them unique

      console.log('File IRIs to be scanned: ' + JSON.stringify(filesToScan));

      const fileResults = [];

      for (const file of filesToScan) {
        fileResults.push(await scanAndStoreFile(file));
      }

      logFileResults(fileResults);
    } catch (e) {
      console.log(e);
      res.status(500).send('Uncaught error in /delta: ' + e);
      // TODO: Re-throw error? Because not sure if the response 500
      //       will be received (e.g. /delta already sent 202 or /post
      //       connection timeout during long scan). If the result was
      //       not "benign", but not stored because of an error, an
      //       earlier "benign" result for the same file will remain the
      //       latest result. Perhaps such errors should require more
      //       attention.
      //       OTOH: - Re-throwing lets the entire service crash.
      //       - Perhaps it is the user's responsibility anyway to
      //       check that the last malware-analyse is recent enough.
      //       - Already a note about this in README.
      //       Could be somewhat mitigated by storing a malware analysis
      //       with only analysis-started before the scan, and update it
      //       after the scan.
    }
  },
);

/**
 * Scans a single file and stores the result.
 *
 * @param {Object} body Request body should be in JSON-format with
 *                      `file` containing a logical file IRI as a single String.
 *                      E.g. { "file": "http://mu.semte.ch/services/file-service/files/6543bc046ea4f3000e00000c" }
 * @return [201] if file was found in database, a malware analysis ran and the
 *               results were sent to the database. The response body contains
 *               the malware analysis results and the database response.
 *               - If the scan failed, the result will be "unknown".
 *               - If databaseResponse is null the result was not inserted in
 *                 any graph, most likely because file IRI was not in any graph.
 * @return [400] if request malformed.
 * @return [422] if no related physical file is found in database.
 */
app.post(
  '/scan',
  async function (req, res) {
    try {
      const body = req.body;
      if (LOG_INCOMING_SCAN_REQUESTS) {
        console.log(`Receiving scan request : ${JSON.stringify(body)}`);
      }

      const logicalFileIRI = body.file;
      if (
        !(
          typeof logicalFileIRI === 'string' || logicalFileIRI instanceof String
        ) ||
        !logicalFileIRI.length
      ) {
        return res.status(400).send('`file` not a non-empty String');
      }

      if (logicalFileIRI.startsWith('share://')) {
        // TODO: Be flexible and lookup the logical file IRI? Can we assume
        //       that, even if the physical file IRI exists in multiple graphs,
        //       they will all be related to the same logical file IRI?
        return res
          .status(422)
          .send('`file` is a physical file IRI, should be a logical file IRI');
      }

      // TODO: Check for existence of `<logicalFileIRI> a nfo:FileDataObject`?

      const fileResult = await scanAndStoreFile(logicalFileIRI);

      console.dir(fileResult, { depth: null });

      res.status(201).send(fileResult.resourceObject);
    } catch (e) {
      console.log(e);
      res.status(500).send('Uncaught error in /scan: ' + e);
      // TODO: Same question as for /delta: Re-throw error?
    }
  },
);

/**
 * Scans all files that do not have a malware analysis yet, e.g. files that
 * were uploaded before this service was added or while it was not running.
 *
 * Query parameter `since` (optional): only scan files created at or after
 * this date (e.g. 14-04-2026). Defaults to VIRUS_SCANNER_SCAN_UNSCANNED_SINCE.
 *
 * @return [202] if the scan was started. Results are logged and stored.
 * @return [400] if `since` is not written as DD-MM-YYYY.
 * @return [409] if such a scan is already running.
 */
app.post('/scan-unscanned', function (req, res) {
  let since = SCAN_UNSCANNED_SINCE;
  if (req.query.since) {
    try {
      since = parseDate(String(req.query.since));
    } catch (e) {
      return res.status(400).send(`\`since\`: ${e.message}`);
    }
  }
  if (isScanningUnscannedFiles) {
    return res.status(409).send('Already scanning unscanned files');
  }
  res.status(202).send();
  scanUnscannedFiles(since).catch((e) => {
    console.log('Error while scanning unscanned files:');
    console.log(e);
  });
});

app.use(errorHandler);

/**
 * Scans a file and stores the result of the scan in the database.
 *
 * @async
 * @function
 * @param {String} logicalFileIRI - IRI of the logical/virtual file to scan.
 * @returns {Object} The properties returned by scanFile() and
 *          storeMalwareAnalysis(), plus:
 *          .file - The requested file IRI.
 */
async function scanAndStoreFile(logicalFileIRI) {
  const scanFileResult = await scanFile(logicalFileIRI);

  const storeResult = await storeMalwareAnalysis(
    logicalFileIRI,
    scanFileResult.stixMalwareAnalysis,
  );

  return {
    file: logicalFileIRI,
    ...scanFileResult,
    ...storeResult,
  };
}

/**
 * Logs the results of a batch of scanned files.
 *
 * @param {Array} fileResults - Results of scanAndStoreFile().
 */
function logFileResults(fileResults) {
  console.log('Finished scanning files.');
  console.log('\nDetailed results per file:');
  console.dir(fileResults, { depth: null });

  console.log('\nFiles per STIX Malware Analysis result:');
  const resultValues = [
    ...new Set([
      ...STIX_MALWARE_RESULT_OV,
      ...fileResults
        .map((fileResult) => fileResult.stixMalwareAnalysis.result)
        .sort(),
    ]),
  ];
  resultValues.map((resultValue) => {
    console.log('- ' + resultValue + ' :');
    console.log(
      fileResults
        .filter(
          (fileResult) => fileResult.stixMalwareAnalysis.result === resultValue,
        )
        .map((fileResult) => fileResult.file),
    );
  });

  const filesNoDatabaseUpdate = fileResults.filter(
    (fileResult) => !fileResult.storedInGraphs?.length,
  );
  if (filesNoDatabaseUpdate.length) {
    console.log(
      '\nFiles for which the malware analysis resource object was not ' +
        'added to any graph:',
    );
    console.dir(filesNoDatabaseUpdate, { depth: null });
  }
}

/**
 * Scans all logical files that do not have a malware analysis yet.
 *
 * @async
 * @function
 * @param {Date|null} since - Only scan files created at or after this
 *                            date(time). Null means files of any age.
 */
async function scanUnscannedFiles(since = SCAN_UNSCANNED_SINCE) {
  if (isScanningUnscannedFiles) return;
  isScanningUnscannedFiles = true;
  try {
    console.log(
      'Looking for files without a malware analysis' +
        (since ? `, created since ${since.toISOString()}.` : '.'),
    );
    const fileResults = [];
    // A scanned file has a malware analysis, so every batch holds new files.
    let filesToScan = await getUnscannedFileIRIs(since);
    while (filesToScan.length) {
      for (const file of filesToScan) {
        fileResults.push(await scanAndStoreFile(file));
      }
      filesToScan = await getUnscannedFileIRIs(since);
    }

    if (fileResults.length) {
      logFileResults(fileResults);
    } else {
      console.log('No files without a malware analysis found.');
    }
  } finally {
    isScanningUnscannedFiles = false;
  }
}

/**
 * Scans a file for viruses.
 *
 * @async
 * @function
 * @param {String} fileIRI - IRI file to scan. This can be a logical/virtual
 *                           file IRI or a physical/stored file IRI.
 * @returns {Object} Properties:
 *          .stixMalwareAnalysis - The malware analysis details. Remarks:
 *                                 - result: If "unknown", see .error.
 *                                 - sampleRef: Not set, see .lookups.
 *          .error - Error object (if any).
 *          .lookups - Results of lookups from the requested file IRI to
 *                     the physical file path.
 */
async function scanFile(fileIRI) {
  const ret = {
    stixMalwareAnalysis: {
      analysisStarted: new Date(),
      analysisEnded: undefined,
      result: 'unknown',
      resultName: undefined,
    },
    error: undefined,
    lookups: undefined,
  };
  let physicalFileIRI;
  let file;

  try {
    physicalFileIRI = fileIRI.startsWith('share://')
      ? fileIRI
      : await getPhysicalFileIRI(fileIRI);
    if (physicalFileIRI === null) {
      throw new Error('No physical file IRI found for: ' + fileIRI);
    }

    file = filePathFromIRI(physicalFileIRI);

    if (!existsSync(file)) {
      throw new Error('File not found on disk: ' + JSON.stringify(file));
    }
    const clamscanResult = await clamscanFile(file);
    const fileHasVirus = clamscanResult.isInfected;
    switch (fileHasVirus) {
      case false:
        ret.stixMalwareAnalysis.result = 'benign';
        break;
      case true:
        if (
          clamscanResult.viruses.length &&
          clamscanResult.viruses.every((virus) =>
            virus.startsWith(CLAMAV_LIMITS_EXCEEDED_PREFIX),
          )
        ) {
          throw new Error(
            'File exceeds clamd scan limits: ' +
              JSON.stringify(clamscanResult.viruses),
          );
        }
        ret.stixMalwareAnalysis.result = 'malicious';
        ret.stixMalwareAnalysis.resultName = JSON.stringify(
          clamscanResult.viruses,
        );
        break;
      case null:
        throw new Error('clamscan JS returned null: Unable to scan');
        break; // eslint-disable-line no-unreachable
      default:
        throw new Error('Unexpected return value from clamscan JS');
    }
  } catch (e) {
    ret.error = e;
  }
  ret.stixMalwareAnalysis.analysisEnded = new Date();
  ret.lookups = {
    requestedFileIRI: fileIRI,
    physicalFileIRI,
    physicalFilePath: file,
  };
  console.log(ret);
  return ret;
}

/**
 * Calls the clamscan JS library to scan a file for viruses.
 *
 * The file content is streamed to clamd, so clamd does not need access to
 * the file itself.
 *
 * @async
 * @function
 * @param {String} path - Path of file to scan.
 * @returns {Object} As per clamscan 2.1.2:
 * - `isInfected` (boolean) **True**: File is infected;
 *                          **False**: File is clean.
 *                          **NULL**: Unable to scan.
 * - `viruses` (array) An array of any viruses found in the scanned file.
 */
async function clamscanFile(path) {
  console.log('Running virus scan on file: ' + JSON.stringify(path));
  const scanner = await new NodeClam().init({
    clamscan: {
      // Do not use clamscan binary because it loads database on every run.
      active: false,
    },
    clamdscan: {
      socket: '/var/run/clamav/clamd.ctl', // Unix domain socket
      host: false, // Do not connect via TCP interface
      port: false, // Do not connect via TCP interface
      timeout: CLAMD_TIMEOUT,
      localFallback: false, // Do not use local preferred binary to scan if socket/tcp fails
      active: true,
    },
    preference: 'clamdscan',
  });
  const result = await scanner.scanStream(createReadStream(path));
  // clamscan can resolve with an error object if clamd replies with an
  // error, e.g. when the file exceeds StreamMaxLength.
  if (result instanceof Error) throw result;
  console.log(result);
  return result;
  // For now, error handling will be the responsibility of the function caller.
}

/**
 * Converts a physical file IRI to a file path
 *
 * The URI of the stored file uses the share:// protocol and
 * reflects the location where the file resides as a relative
 * path to the share folder. E.g. share://uploads/my-file.pdf
 * means the file is stored at /share/uploads/my-file.pdf.
 * -- https://github.com/mu-semtech/file-service/blob/v3.3.0/README.md#description
 */
function filePathFromIRI(physicalFileIRI) {
  return physicalFileIRI.replace(/^share:\/\//, '/share/');
}
