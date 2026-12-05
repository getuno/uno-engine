// The demo admin sets up and seeds the space.
permit(principal == User::"admin", action, resource);

// You see only your own accounts.
permit(principal, action == Action::"read", resource)
when { resource.table == "accounts" && resource has owner && resource.owner == principal.id };

// Only the owner moves money out. The resource is the first row in `reads`: accounts/{from}.
permit(principal, action == Action::"op:transfer", resource)
when { resource.table == "accounts" && resource has owner && resource.owner == principal.id };
