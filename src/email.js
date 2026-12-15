const RESEND_API_URL = "https://api.resend.com/emails";
const DEFAULT_FROM = "Reverb Daily Media <no-reply@mail.reverbdailymedia.co.za>";

export async function sendEmail(env, {
  to,
  subject,
  html,
  text,
  from = DEFAULT_FROM,
  replyTo
}) {
  if (!env.RESEND_API_KEY) {
    throw new Error("RESEND_API_KEY is not configured");
  }

  if (!to || !subject || (!html && !text)) {
    throw new Error("Email requires to, subject, and html or text content");
  }

  const payload = { from, to, subject };
  if (html) payload.html = html;
  if (text) payload.text = text;
  if (replyTo) payload.reply_to = replyTo;

  const response = await fetch(RESEND_API_URL, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${env.RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(result.message || result.name || `Resend request failed (${response.status})`);
  }

  return result;
}
