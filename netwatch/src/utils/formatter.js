/**
 * formatter.js
 * NetWatch — Data formatting and display utility helpers.
 */

/**
 * Returns current timestamp in HH:MM:SS.mmm format.
 */
export function timestamp() {
  const now = new Date();
  const hms = now.toLocaleTimeString('en-GB', { hour12: false });
  const ms  = String(now.getMilliseconds()).padStart(3, '0');
  return `${hms}.${ms}`;
}

/**
 * Returns HH:MM:SS only (no milliseconds).
 */
export function timestampShort() {
  return new Date().toLocaleTimeString('en-GB', { hour12: false });
}

/**
 * Converts bytes to a human-readable string.
 * @param {number} bytes
 * @returns {string}  e.g. "1.23 MB", "456 KB"
 */
export function formatBytes(bytes) {
  if (bytes >= 1_073_741_824) return (bytes / 1_073_741_824).toFixed(2) + ' GB';
  if (bytes >= 1_048_576)     return (bytes / 1_048_576).toFixed(2)     + ' MB';
  if (bytes >= 1_024)         return (bytes / 1_024).toFixed(1)         + ' KB';
  return bytes + ' B';
}

/**
 * Converts bytes-per-second to a human-readable rate string.
 * @param {number} bps
 * @returns {string}
 */
export function formatRate(bps) {
  if (bps >= 1_000_000) return (bps / 1_000_000).toFixed(2) + ' MB/s';
  if (bps >= 1_000)     return (bps / 1_000).toFixed(1)     + ' KB/s';
  return bps + ' B/s';
}

/**
 * Generates a random IPv4 address string.
 * Avoids loopback (127.x) and reserved ranges.
 * @returns {string}
 */
export function randomIP() {
  const a = randInt(1, 223);
  // Skip loopback
  const b = a === 127 ? 1 : randInt(0, 255);
  return `${a}.${b}.${randInt(0, 255)}.${randInt(1, 254)}`;
}

/**
 * Returns a random integer between min and max inclusive.
 */
export function randInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

/**
 * Picks a random element from an array.
 */
export function pick(arr) {
  return arr[randInt(0, arr.length - 1)];
}

/**
 * Truncates a string to maxLen characters, appending '…' if truncated.
 */
export function truncate(str, maxLen = 20) {
  return str.length > maxLen ? str.slice(0, maxLen - 1) + '…' : str;
}

/**
 * Formats a number with thousands separators.
 */
export function formatNumber(n) {
  return n.toLocaleString();
}

/**
 * Returns a CSS color variable name based on severity level.
 */
export function severityColor(severity) {
  const map = {
    critical: 'var(--accent2)',
    high:     'var(--accent4)',
    medium:   'var(--accent)',
    low:      'var(--accent3)',
  };
  return map[severity] ?? 'var(--text)';
}

/**
 * Clamps a number between min and max.
 */
export function clamp(val, min, max) {
  return Math.max(min, Math.min(max, val));
}
