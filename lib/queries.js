import {
  sparqlEscapeDateTime,
  sparqlEscapeString,
  sparqlEscapeUri,
  uuid,
} from 'mu';
import { querySudo as query, updateSudo as update } from '@lblod/mu-auth-sudo';
import { FILE_TYPES, SCAN_UNSCANNED_GRAPHS } from '../config';

const SCAN_UNSCANNED_BATCH_SIZE = 5000;

/**
 * Gets a batch of logical file IRIs that do not have a malware analysis.
 *
 * @async
 * @function
 * @param {Date|null} since - Only get files created (dct:created) at or
 *                            after this date(time). Files without a
 *                            creation date are then left out.
 * @returns {Array} Logical file IRIs.
 */
export async function getUnscannedFileIRIs(since = null) {
  const graphFilter = SCAN_UNSCANNED_GRAPHS.length
    ? `VALUES ?g { ${SCAN_UNSCANNED_GRAPHS.map(sparqlEscapeUri).join(' ')} }`
    : '';
  const sinceFilter = since
    ? `?file dct:created ?created .
        FILTER (?created >= ${sparqlEscapeDateTime(since)})`
    : '';
  const result = await query(`
    PREFIX stix: <http://docs.oasis-open.org/cti/ns/stix#>
    PREFIX nie: <http://www.semanticdesktop.org/ontologies/2007/01/19/nie#>
    PREFIX dct: <http://purl.org/dc/terms/>
    SELECT DISTINCT ?file
    WHERE {
      ${graphFilter}
      VALUES ?type { ${FILE_TYPES.map(sparqlEscapeUri).join(' ')} }
      GRAPH ?g {
        ?file a ?type .
        ?physicalFile nie:dataSource ?file .
        ${sinceFilter}
      }
      FILTER NOT EXISTS {
        GRAPH ?analysisGraph {
          ?analysis stix:sample_ref ?file .
        }
      }
    }
    ORDER BY ?file
    LIMIT ${SCAN_UNSCANNED_BATCH_SIZE}
  `);
  return result.results.bindings.map((binding) => binding['file'].value);
}

/**
 * Gets the physical file IRI associated to a virtual/logical file IRI
 */
export async function getPhysicalFileIRI(logicalFileIRI) {
  const result = await query(`
    PREFIX nie: <http://www.semanticdesktop.org/ontologies/2007/01/19/nie#>
    SELECT ?physicalFile
    WHERE {
      GRAPH ?g {
        ?physicalFile nie:dataSource ${sparqlEscapeUri(logicalFileIRI)} .
      }
    }
  `);
  if (result.results.bindings.length)
    // `[0]` is based on the assumption that, even if there are triples
    // for the logical file IRI in multiple graphs, they will all be
    // related to the same physical file IRI, so the array will always
    // only contain 1 physical file IRI.
    return result.results.bindings[0]['physicalFile'].value;
  return null;
}

/**
 * Stores the result of a malware-scan in the database.
 *
 * A stix:MalwareAnalysis resource is stored in all graphs containing the
 * supplied file IRI.
 *
 * Notes:
 * - This function does not lookup and flag related file IRIs. If both the
 *   logical/virtual file IRI and physical/stored file IRI need to be flagged,
 *   call this function again for each IRI.
 * - If fileIRI does not exist in any graph in the database, the returned
 *   resource object will not have been inserted anywhere in the database.
 *
 * @param {String} fileIRI - IRI of the file to be flagged.
 * @param {Object} stixMalwareAnalysis - The malware analysis details.
 *        Properties: .analysisStarted: Timestamp of start of analysis.
 *                    .analysisEnded  : Timestamp of end of analysis.
 *                    .result : Usually one of the values from
 *                        STIX 2.1 Malware Result Vocabulary malware-result-ov:
 *                        "malicious", "suspicious", "benign" or "unknown".
 *                        https://docs.oasis-open.org/cti/stix/v2.1/cs01/stix-v2.1-cs01.html#_dtrq0daddkwa
 *                    .resultName : JSON string of array of viruses found.
 *                        Stored as stix:result_name if set.
 * @return {Object} Properties:
 *    .resourceObject: JavaScript object representation of the malware
 *                     analysis resource object.
 *    .storedInGraphs: {Array} IRIs of the graphs in which the malware
 *                     analysis resource object was inserted. Empty if it
 *                     was not inserted anywhere.
 *    .databaseResponse: null if not inserted in any graph. Otherwise
 *        .results.bindings[0].['callret-0'].value {String} Textual database
 *            response mentioning the graphs in which the malware analysis
 *            resource object was inserted (may still be 0, check response).
 */
export async function storeMalwareAnalysis(fileIRI, stixMalwareAnalysis) {
  const ret = {
    resourceObject: undefined,
    databaseResponse: undefined,
    storedInGraphs: undefined,
  };

  const malwareAnalysisId = uuid();
  // TODO: Not http://data.gift/id/virus-scanner/analysis/1 ?
  //       or: http://data.gift/services/id/virus-scanner/analysis/1 ?
  const malwareAnalysisIri =
    'http://data.gift/virus-scanner/analysis/id/'.concat(malwareAnalysisId);

  let databaseResponse;
  try {
    databaseResponse = await update(`
      PREFIX stix: <http://docs.oasis-open.org/cti/ns/stix#>
      PREFIX mu: <http://mu.semte.ch/vocabularies/core/>
      PREFIX nfo: <http://www.semanticdesktop.org/ontologies/2007/03/22/nfo#>
      INSERT {
        GRAPH ?g {
          ${sparqlEscapeUri(malwareAnalysisIri)}
            a stix:MalwareAnalysis;
            mu:uuid ${sparqlEscapeString(malwareAnalysisId)};
            stix:analysis_started ${sparqlEscapeDateTime(
              stixMalwareAnalysis.analysisStarted,
            )};
            stix:analysis_ended ${sparqlEscapeDateTime(
              stixMalwareAnalysis.analysisEnded,
            )};
            stix:result ${sparqlEscapeString(stixMalwareAnalysis.result)};
            ${
              stixMalwareAnalysis.resultName
                ? `stix:result_name ${sparqlEscapeString(
                    stixMalwareAnalysis.resultName,
                  )};`
                : ''
            }
            stix:sample_ref ${sparqlEscapeUri(fileIRI)} .
        }
      }
      WHERE {
        VALUES ?fileType { ${FILE_TYPES.map(sparqlEscapeUri).join(' ')} }
        GRAPH ?graph {
          ${sparqlEscapeUri(fileIRI)} a ?fileType .
        }
        BIND(?graph AS ?g)
      }
    `);
    const storedIn = await query(`
      PREFIX stix: <http://docs.oasis-open.org/cti/ns/stix#>
      SELECT DISTINCT ?g
      WHERE {
        GRAPH ?g {
          ${sparqlEscapeUri(malwareAnalysisIri)} a stix:MalwareAnalysis .
        }
      }
    `);
    ret.storedInGraphs = storedIn.results.bindings.map(
      (binding) => binding['g'].value,
    );
  } catch (e) {
    console.log(
      `Failed to store malware analysis of <${fileIRI}> in triplestore: \n ${e}`,
    );
    throw e;
  }

  ret.resourceObject = {
    data: {
      type: 'malware-analyses',
      id: malwareAnalysisId,
      attributes: {
        // TODO: Ok to include uri? Not a property in database, but
        //       mu-cl-resource include-uri also adds it as an attribute.
        uri: malwareAnalysisIri,
        'analysis-started': stixMalwareAnalysis.analysisStarted,
        'analysis-ended': stixMalwareAnalysis.analysisEnded,
        result: stixMalwareAnalysis.result,
        'result-name': stixMalwareAnalysis.resultName,
        'sample-ref': fileIRI,
      },
    },
    // TODO: links.self
  };
  ret.databaseResponse = databaseResponse;
  console.log(ret);
  return ret;
}
