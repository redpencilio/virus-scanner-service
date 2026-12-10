/**
 * Parses a comma-separated list.
 *
 * @param {String} value - The list to parse.
 * @returns {Array} The non-empty items, without surrounding whitespace.
 */
export function parseList(value) {
  if (!value) return [];
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length);
}

/**
 * Parses a positive integer.
 *
 * @param {String} value - The number to parse.
 * @param {Number} defaultValue - Returned if value is not a positive integer.
 * @returns {Number} The number, or defaultValue.
 */
export function parsePositiveInt(value, defaultValue) {
  const parsed = parseInt(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : defaultValue;
}

/**
 * Parses a date written as day-month-year, e.g. "14-04-2026".
 *
 * @param {String} value - The date to parse.
 * @returns {Date|null} The date (midnight UTC), or null if value is empty.
 * @throws {Error} If value is not written as DD-MM-YYYY.
 */
export function parseDate(value) {
  if (!value) return null;
  const match = /^(\d{2})-(\d{2})-(\d{4})$/.exec(value.trim());
  if (!match) {
    throw new Error(`Not a date like 14-04-2026: ${JSON.stringify(value)}`);
  }
  const [, day, month, year] = match;
  return new Date(Date.UTC(year, month - 1, day));
}
