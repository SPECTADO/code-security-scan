import cron from "node-cron";
import Queue from "bull";

export function runImport(file: string) {
  return file.length;
}

cron.schedule("*/5 * * * *", () => {
  runImport("nightly.csv");
});

const emails = new Queue("emails");
emails.process(async (job) => sendEmail(job.data));

function sendEmail(data: unknown) {
  return data;
}
