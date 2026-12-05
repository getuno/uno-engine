// The demo admin sets up and seeds the space.
permit(principal == User::"admin", action, resource);

// Every member sees the member list.
permit(principal, action == Action::"read", resource)
when { resource.table == "members" && principal has role };

// Members see tasks of their projects.
permit(principal, action == Action::"read", resource)
when {
  resource.table == "tasks" && resource has project &&
  principal has projects && principal.projects.contains(resource.project)
};

// Managers see every task.
permit(principal, action == Action::"read", resource)
when { resource.table == "tasks" && principal has role && principal.role == "manager" };

// set_status: the assignee or a manager. The resource is the first row in `reads`: tasks/{task}.
permit(principal, action == Action::"op:set_status", resource)
when {
  resource.table == "tasks" &&
  ((resource has assignee && resource.assignee == principal.id) ||
   (principal has role && principal.role == "manager"))
};

// Managers create, change and delete tasks with the built-in operations.
permit(principal, action in [Action::"insert", Action::"update", Action::"delete"], resource)
when { resource.table == "tasks" && principal has role && principal.role == "manager" };
