(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.MigrationSheets = api;
})(typeof globalThis === 'undefined' ? this : globalThis, function () {
  'use strict';

  const scope = 'https://www.googleapis.com/auth/spreadsheets.readonly';

  function parseSpreadsheetId(value) {
    try {
      const url = new URL(value);
      if (url.protocol !== 'https:' || url.hostname !== 'docs.google.com' || url.port ||
          url.username || url.password || url.search.length > 2049 || url.hash.length > 2049) return null;
      const match = /^\/spreadsheets\/d\/([A-Za-z0-9_-]{20,200})(?:\/edit)?$/.exec(url.pathname);
      return match ? match[1] : null;
    } catch (_) {
      return null;
    }
  }

  return Object.freeze({ scope, parseSpreadsheetId });
});
