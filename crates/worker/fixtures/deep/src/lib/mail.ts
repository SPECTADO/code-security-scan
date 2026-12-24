export async function sendMail(to: string, subject: string, text: string) {
  await fetch("http://mailer.internal/send", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ to, subject, text }),
  });
}
