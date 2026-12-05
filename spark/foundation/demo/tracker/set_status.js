export function check({ args, rows, me }) {
  const task = rows[`tasks/${args.task}`];
  if (!task) return "no_such_task";
  if (task.assignee !== me.id && me.role !== "manager") return "not_assignee";
  return true;
}

export function apply({ args }) {
  return { [`tasks/${args.task}`]: { status: args.status } };
}
