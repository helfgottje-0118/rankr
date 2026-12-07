const GREETINGS = (name) => [`Hi ${name},`, `Hello ${name},`, `Hi there ${name},`];

const FINDING_LINES = (audit) => {
  const top = [...(audit.findings || [])].sort((a, b) => b.points - a.points).slice(0, 3);
  return top.map((f) => `- ${f.message}`).join("\n");
};

const SEC_LINES = (audit) => (audit.findings || [])
  .filter((finding) => finding.category === "security")
  .map((finding) => `- Security observation: ${finding.message}`);

const PAIN_LINES = (audit) => {
  const sec = SEC_LINES(audit);
  const top = [...(audit.findings || [])]
    .filter((f) => f.category !== "security")
    .sort((a, b) => b.points - a.points)
    .slice(0, 3)
    .map((f) => `- ${f.message}`);
  return [...sec, ...top].slice(0, 4).join("\n") || "- No standout issues, but there's room to convert more visitors.";
};

const SIGNATURES = (yourName) => [
  yourName ? `Best,\n${yourName}` : `Best,\nYour Team`,
  yourName ? `Cheers,\n${yourName}` : `Kind regards,\nYour Team`,
  yourName ? `Thanks,\n${yourName}` : `All the best,\nYour Team`,
];

export function draftMessage({ owner, audit, yourName = "", yourPhone = "", variant = 0 }) {
  const name = owner.ownerName || "";
  const email = owner.email || "";
  const domain = audit.domain || "";
  const business = audit.businessName || domain;

  const greeting = name ? ["Hi", `Hello`, `Hi there`][variant] + ` ${name},` : ["Hi there,", "Hello,", "Hi,"][variant];

  const intro = [
    `I was running a quick health check on ${domain} and wanted to pass along a few honest observations about ${business}.`,
    `I took a close look at ${domain} recently, and a few things jumped out that are quietly costing ${business} customers.`,
    `While looking over ${domain}, I noticed a handful of issues every business owner would want to know about.`,
  ][variant];

  const pivot = [
    "All of these are fixable — some are free, some take an afternoon. Either way they pay for themselves quickly in questions, calls, and bookings from people who are already searching for exactly what you offer.",
    "These are the kind of fixes that show up directly in how many visitors turn into actual customers.",
    "Each one is straightforward to fix, and the payoff is immediate visibility and trust with people who land on your site.",
  ][variant];

  const ask = [
    "Would you be open to a quick call? I'll walk you through what I found and show you the fixes as short videos.",
    "If it's helpful, I can send over a step-by-step plan for the top fixes — no obligation.",
    "Want me to send a short video walking through the most impactful fix?",
  ][variant];

  const signoff = SIGNATURES(yourName)[variant];

  let buttress = "";
  if (yourPhone) {
    buttress += `\nYou can also reach me anytime at ${yourPhone}.\n`;
  }

  let subject;
  if (name && domain) subject = `${domain} — quick heads-up${business ? ` about ${business}` : ""}`;
  else if (domain) subject = `A quick heads-up about ${domain}`;
  else subject = "Quick heads-up about your website";

  const body =
`${greeting}

${intro}

Here's what I found:

${PAIN_LINES(audit)}
${pivot}

${ask}${buttress}
${signoff}`;

  return {
    to: email || "",
    toName: name || "",
    subject,
    body,
  };
}