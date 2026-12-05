/**
 * Real-time notifications — admin is told in seconds, not in a weekly report.
 * Channels: console (always), Slack webhook, generic webhook, email (via webhook in prod).
 * Critical/high events call this automatically from server.js.
 */

export async function notifyAdmin(event) {
  const msg = `🛡️ SENTINEL ${event.severity?.toUpperCase()} — ${event.type}\n${event.detail}\nIP: ${event.ip} (${event.geo?.city || ''}, ${event.geo?.country || ''}) • Path: ${event.path} • Action: ${event.action} • ${event.ts}`;
  console.log(msg);
  const slack = process.env.SLACK_WEBHOOK_URL;
  if (slack) {
    try {
      await fetch(slack, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: msg }) });
    } catch {}
  }
  const emailHook = process.env.ADMIN_EMAIL;
  if (emailHook) console.log(`[notify] email to ${emailHook} (wire to SES/SendGrid in prod)`);
  return { ok: true };
}

export async function notifyWebhook(event) {
  const url = process.env.WEBHOOK_URL;
  if (!url) return { ok: false, reason: 'no WEBHOOK_URL' };
  try {
    await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source: 'sentinel', event }) });
    return { ok: true };
  } catch (e) { return { ok: false, error: String(e) }; }
}
