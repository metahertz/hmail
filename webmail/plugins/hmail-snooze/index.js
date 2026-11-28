// Snooze for Bulwark Webmail.
//
// Snoozing a message sets the keyword `hmail-snooze-<unix seconds>` on it and
// moves it to the "Snoozed" folder. Nothing else is stored: the h-mail worker
// (worker/snooze.py) reads that keyword on the server and moves the message
// back to the Inbox, unread, when the time has passed. Keep the keyword format
// and folder name in step with the worker.
'use strict';

var PREFIX = 'hmail-snooze-';
var FOLDER = 'Snoozed';
var WAKE_HOUR = 8;

var api = null;

/** Unix seconds for a preset, relative to `now` (a Date). */
function presetTime(id, now) {
  var at = new Date(now.getTime());
  if (id === 'hours') {
    at.setTime(at.getTime() + 3 * 3600 * 1000);
  } else if (id === 'tomorrow') {
    at.setDate(at.getDate() + 1);
    at.setHours(WAKE_HOUR, 0, 0, 0);
  } else if (id === 'monday') {
    // The next Monday that is not today.
    at.setDate(at.getDate() + (((8 - at.getDay()) % 7) || 7));
    at.setHours(WAKE_HOUR, 0, 0, 0);
  } else {
    return null;
  }
  return Math.floor(at.getTime() / 1000);
}

/**
 * Unix seconds for what the user typed, or null when it isn't understood or
 * isn't in the future. Accepts "3h", "2d", "2026-12-24" and "2026-12-24 14:30"
 * (local time).
 */
function parseWhen(text, now) {
  var input = String(text || '').trim().toLowerCase();
  var at = null;
  var relative = /^(\d{1,3})\s*([hd])$/.exec(input);
  var absolute = /^(\d{4})-(\d{1,2})-(\d{1,2})(?:[ t](\d{1,2}):(\d{2}))?$/.exec(input);
  if (relative) {
    at = new Date(now.getTime() + Number(relative[1]) * (relative[2] === 'h' ? 3600 : 86400) * 1000);
  } else if (absolute) {
    var hour = absolute[4] === undefined ? WAKE_HOUR : Number(absolute[4]);
    var minute = absolute[5] === undefined ? 0 : Number(absolute[5]);
    at = new Date(Number(absolute[1]), Number(absolute[2]) - 1, Number(absolute[3]), hour, minute, 0, 0);
    // Reject dates the Date constructor rolled over, such as 2026-02-31.
    if (at.getMonth() !== Number(absolute[2]) - 1 || at.getDate() !== Number(absolute[3]) || hour > 23 || minute > 59) return null;
  }
  if (!at || isNaN(at.getTime()) || at.getTime() <= now.getTime()) return null;
  return Math.floor(at.getTime() / 1000);
}

function snoozeKeywords(email) {
  return ((email && email.keywords) || []).filter(function (k) { return k.indexOf(PREFIX) === 0; });
}

async function findFolder(match) {
  var boxes = await api.mailboxes.list();
  for (var i = 0; i < boxes.length; i++) if (match(boxes[i])) return boxes[i];
  return null;
}

async function clearSnooze(emailId) {
  var changes = {};
  snoozeKeywords(await api.email.get(emailId)).forEach(function (k) { changes[k] = false; });
  if (Object.keys(changes).length) await api.email.updateKeywords(emailId, changes);
}

async function snooze(emailIds, until) {
  var folder = await findFolder(function (m) { return m.name === FOLDER && !m.parentId; });
  if (!folder) {
    // The worker creates the folder on its first pass over a new mailbox.
    await api.ui.alert({ title: 'Snooze', message: 'The Snoozed folder does not exist yet. Reload the page in a minute and try again.' });
    return;
  }
  var marked = [];
  try {
    for (var i = 0; i < emailIds.length; i++) {
      await clearSnooze(emailIds[i]);
      var change = {};
      change[PREFIX + until] = true;
      await api.email.updateKeywords(emailIds[i], change);
      marked.push(emailIds[i]);
    }
    await api.email.move(emailIds, folder.id);
  } catch (err) {
    // A message that kept its keyword without moving would look snoozed but never wake.
    for (var j = 0; j < marked.length; j++) await clearSnooze(marked[j]).catch(function () {});
    throw err;
  }
}

async function unsnooze(emailIds) {
  var inbox = await findFolder(function (m) { return m.role === 'inbox'; });
  if (!inbox) throw new Error('This account has no Inbox');
  for (var i = 0; i < emailIds.length; i++) await clearSnooze(emailIds[i]);
  await api.email.move(emailIds, inbox.id);
}

exports.activate = async function (host) {
  api = host;
  var snoozeActions = [
    { id: 'hours', label: 'Snooze for 3 hours', icon: 'clock', order: 1 },
    { id: 'tomorrow', label: 'Snooze until tomorrow, 8:00', icon: 'clock', order: 2 },
    { id: 'monday', label: 'Snooze until Monday, 8:00', icon: 'clock', order: 3 },
    { id: 'custom', label: 'Snooze until…', icon: 'clock', order: 4 },
  ];
  var single = snoozeActions
    .map(function (a) { return Object.assign({ notKeyword: PREFIX + '*' }, a); })
    .concat([{ id: 'unsnooze', label: 'Unsnooze', icon: 'clock', order: 5, hasKeyword: PREFIX + '*' }]);
  await api.ui.setActions('reader-actions', single);
  await api.ui.setActions('message-row-actions', single);
  await api.ui.setActions('message-bulk-actions', snoozeActions);
};

exports.hooks = {
  async onAction(event) {
    var context = event.context || {};
    var emailIds = context.emailIds || (context.emailId ? [context.emailId] : []);
    if (!emailIds.length) return;
    try {
      if (event.actionId === 'unsnooze') {
        await unsnooze(emailIds);
        return;
      }
      var now = new Date();
      var until = presetTime(event.actionId, now);
      if (event.actionId === 'custom') {
        var answer = await api.ui.prompt({
          title: 'Snooze until',
          message: 'A date, a date and time, or a number of hours or days.',
          confirmLabel: 'Snooze',
          fields: [{ name: 'when', label: 'Until', placeholder: '2026-12-24 14:30, 3h or 2d', required: true }],
        });
        if (!answer) return;
        until = parseWhen(answer.when, now);
        if (until === null) {
          await api.ui.alert({ title: 'Snooze', message: 'That is not a time in the future. Use 2026-12-24, 2026-12-24 14:30, 3h or 2d.' });
          return;
        }
      }
      if (until !== null) await snooze(emailIds, until);
    } catch (err) {
      await api.ui.alert({ title: 'Snooze', message: 'Could not do that: ' + ((err && err.message) || err) });
    }
  },
};

// For the unit tests (tests/test_snooze_plugin.mjs); the plugin host ignores it.
exports._test = { presetTime: presetTime, parseWhen: parseWhen };
