export const bands = [
  ["Micro", 1, 4999], ["Starter", 5000, 19999], ["Bronze", 20000, 49999],
  ["Silver", 50000, 99999], ["Gold", 100000, 199999], ["Platinum", 200000, 499999],
  ["Diamond", 500000, 999999], ["Elite", 1000000, 2499999],
  ["Grand Bounty", 2500000, Infinity],
];

export function overlaps(reward, low, high) {
  const lower = reward.min ?? reward.max;
  const upper = reward.max ?? reward.min;
  return lower <= high && upper >= low;
}

export function categories(program) {
  if (program.rewardKind === "unpaid") return ["Unpaid disclosure"];
  const usd = program.rewards.filter(reward => reward.currency === "USD");
  if (!usd.length) return ["Reward unknown"];
  return bands.filter(([, low, high]) => usd.some(reward => overlaps(reward, low, high)))
    .map(([label]) => label);
}
