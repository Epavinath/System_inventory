/**
 * Receives inventory data from Collect-SystemInventory.ps1
 * One row per machine (matched by Hostname). Re-running updates the same row.
 */
const TOKEN = 'CHANGE_THIS_TO_A_LONG_RANDOM_SECRET';
const SHEET_NAME = 'Inventory';

function doPost(e) {
  const lock = LockService.getScriptLock();
  try {
    lock.waitLock(30000); // handles many machines posting at once

    const data = JSON.parse(e.postData.contents);
    if (data.token !== TOKEN) return reply('error', 'unauthorized');

    const rec = data.record;
    if (!rec || !rec.Hostname) return reply('error', 'missing Hostname');

    const ss = SpreadsheetApp.getActiveSpreadsheet();
    const sheet = ss.getSheetByName(SHEET_NAME) || ss.insertSheet(SHEET_NAME);

    // Header row: create it, then add any new columns the script sends later
    let headers = [];
    if (sheet.getLastRow() === 0) {
      headers = Object.keys(rec);
      sheet.getRange(1, 1, 1, headers.length).setValues([headers]).setFontWeight('bold');
      sheet.setFrozenRows(1);
    } else {
      headers = sheet.getRange(1, 1, 1, sheet.getLastColumn()).getValues()[0];
      Object.keys(rec).forEach(k => {
        if (headers.indexOf(k) === -1) {
          headers.push(k);
          sheet.getRange(1, headers.length).setValue(k).setFontWeight('bold');
        }
      });
    }

    const row = headers.map(h => (rec[h] === undefined || rec[h] === null) ? '' : rec[h]);

    // Find existing row for this hostname
    const hostCol = headers.indexOf('Hostname') + 1;
    let targetRow = -1;
    const lastRow = sheet.getLastRow();
    if (lastRow > 1) {
      const hosts = sheet.getRange(2, hostCol, lastRow - 1, 1).getValues().flat();
      const idx = hosts.findIndex(h => String(h).toLowerCase() === String(rec.Hostname).toLowerCase());
      if (idx !== -1) targetRow = idx + 2;
    }

    if (targetRow === -1) {
      sheet.appendRow(row);
      return reply('ok', 'added ' + rec.Hostname);
    }
    sheet.getRange(targetRow, 1, 1, row.length).setValues([row]);
    return reply('ok', 'updated ' + rec.Hostname);

  } catch (err) {
    return reply('error', String(err));
  } finally {
    lock.releaseLock();
  }
}

function reply(status, message) {
  return ContentService
    .createTextOutput(JSON.stringify({ status: status, message: message }))
    .setMimeType(ContentService.MimeType.JSON);
}
