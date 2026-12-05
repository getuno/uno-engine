export function check({ args, rows, me }) {
  const from = rows[`accounts/${args.from}`];
  const to = rows[`accounts/${args.to}`];
  if (!from || !to) return "no_such_account";
  if (args.from === args.to) return "same_account";
  if (!Number.isInteger(args.amount) || args.amount <= 0) return "bad_amount";
  if (from.owner !== me.id) return "not_your_account";
  return true;
}

export function apply({ args, rows }) {
  const from = rows[`accounts/${args.from}`];
  const to = rows[`accounts/${args.to}`];
  return {
    [`accounts/${args.from}`]: { balance: from.balance - args.amount },
    [`accounts/${args.to}`]: { balance: to.balance + args.amount },
  };
}
