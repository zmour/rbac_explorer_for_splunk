RBAC Explorer and Access Review for Splunk

**Download:** [rbac_explorer_for_splunk-1.1.0.tgz](https://github.com/zmour/rbac_explorer_for_splunk/releases/latest)
==========================================

See who can do what in Splunk Enterprise and Splunk Cloud Platform, find risky access, and run periodic access
reviews. Zero configuration.

- Roles: inheritance chain (imported roles, recursively), effective and privileged capabilities, searchable indexes
  (srchIndexesAllowed with wildcards; '*' never covers internal indexes), search filter, member count.
- Users: Splunk, SAML and LDAP users with every role they reach, effective access, admin flag, last login and
  inactivity (local accounts).
- Index access matrix: for every index, the roles and users that can search it.
- Risk findings (| rbac view=review): non-admin role inheriting admin or sc_admin, privileged capabilities on
  non-admin roles (admin_all_objects, edit_roles, edit_user, delete_by_keyword...), all-index access, sc_admin missing
  capabilities that other roles have (Splunk Cloud), users without a role, users able to delete data, inactive local
  (admin) accounts.
- Access review: record keep / change / revoke decisions per user; the review dashboard shows who is due (90 days).
- Read-only view: daily snapshot searches write the model to lookups so users without admin rights can read it.
- Alert: "RBAC - high severity findings" (disabled) - add an email, Microsoft Teams or ServiceNow action.

The | rbac command reads authorization/roles, authentication/users and data/indexes with your own session; the
live views need admin or sc_admin.

Support: ali.zemour@gmail.com

## License

Apache-2.0. Bundled libraries keep their own license.
