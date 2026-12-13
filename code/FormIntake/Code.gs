/**
 * One web app for all forms. Nothing a visitor sends is rejected or dropped.
 *
 * Settings are in Project Settings > Script Properties, so adding a form needs no code change:
 *   FOLDER_<form>   Drive folder ID for that form, e.g. FOLDER_trusted-sender-registration
 *   FORMAT_<form>   "csv" appends to one <form>-submissions.csv; otherwise one JSON file per submission
 *   FOLDER_review   for unknown forms, bot hits, oversized and unreadable submissions (FORMAT_review works too)
 *
 * The web app URL is visible in every page that posts to it, so treat stored content as untrusted.
 * Unsubscribe tokens are stored only as "sha256:<base64>" (not possible if the body is not JSON).
 */
const TOKEN_FIELDS = ['token', 'unsubscribeToken'];
const LARGE_CHARS = 20000;
const CSV_COLUMNS = ['receivedAt', 'status', 'form', 'formVersion', 'submitterEmail', 'submitterPhone',
  'unsubscribeToken', 'reasons', 'representativeSignature', 'payload'];

function doPost(e) {
  try {
    store((e && e.postData && e.postData.contents) || '');
    return reply(true);
  } catch (err) {
    console.error(err); // details stay in the execution log, not in the response
    return reply(false); // only when the submission could not be saved
  }
}

function store(raw) {
  let payload = null;
  try { payload = JSON.parse(raw); } catch (err) { /* kept as text below */ }
  const readable = payload !== null && typeof payload === 'object' && !Array.isArray(payload);
  if (readable) {
    TOKEN_FIELDS.forEach(function (field) {
      if (payload[field]) payload[field] = hashToken(String(payload[field]));
    });
  }

  const properties = PropertiesService.getScriptProperties();
  const form = readable ? formName(payload) : '';
  let status = 'ok';
  if (!readable) status = 'unreadable';
  else if (payload.website) status = 'bot';
  else if (raw.length > LARGE_CHARS) status = 'oversized';
  else if (!form || !properties.getProperty('FOLDER_' + form)) status = 'unknown-form';

  const target = status === 'ok' ? form : 'review';
  const folderId = properties.getProperty('FOLDER_' + target);
  if (!folderId) throw new Error('set the script property FOLDER_' + target);
  const folder = DriveApp.getFolderById(folderId);
  const text = readable ? JSON.stringify(payload, null, 2) : raw;
  const receivedAt = new Date().toISOString();

  if (String(properties.getProperty('FORMAT_' + target)).toLowerCase() === 'csv') {
    const data = readable ? payload : {};
    appendCsv(folder, target + '-submissions.csv', {
      receivedAt: receivedAt, status: status, form: form, formVersion: data.formVersion,
      submitterEmail: data.submitterEmail, submitterPhone: data.submitterPhone,
      unsubscribeToken: data.unsubscribeToken || data.token,
      reasons: Array.isArray(data.reasons) ? data.reasons.join('|') : data.reasons,
      representativeSignature: data.representativeSignature, payload: readable ? JSON.stringify(payload) : raw
    });
  } else {
    // the file holds only the submission, so registration_intake.py can read it as it is
    const name = receivedAt + '_' + status + '_' + Utilities.getUuid() + '.json';
    folder.createFile(name, text, 'application/json');
  }
}

/** The shared handler sends formType. The general unsubscribe page sends neither formType nor form. */
function formName(payload) {
  const named = payload.formType || payload.form;
  if (named) return /^[A-Za-z0-9_-]{1,60}$/.test(named) ? String(named) : '';
  return payload.submitterEmail || payload.submitterPhone ? 'general-unsubscribe' : '';
}

function appendCsv(folder, filename, row) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const files = folder.getFilesByName(filename);
    const file = files.hasNext() ? files.next()
      : folder.createFile(filename, CSV_COLUMNS.join(',') + '\n', 'text/csv');
    const line = CSV_COLUMNS.map(function (column) { return csvCell(row[column]); }).join(',');
    file.setContent(file.getBlob().getDataAsString('UTF-8') + line + '\n');
  } finally {
    lock.releaseLock();
  }
}

/** A leading =, +, - or @ would run as a formula in a spreadsheet, so it is prefixed with an apostrophe. */
function csvCell(value) {
  let text = String(value == null ? '' : value);
  if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
  return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

function hashToken(token) {
  const digest = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, token, Utilities.Charset.UTF_8);
  return 'sha256:' + Utilities.base64Encode(digest);
}

function reply(ok) {
  return ContentService.createTextOutput(JSON.stringify({ ok: ok })).setMimeType(ContentService.MimeType.JSON);
}
