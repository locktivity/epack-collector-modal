# Changelog

## Unreleased

- The collector is built on epack v0.14.3.

## v0.2.6

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.2.5

- The collector is built on epack v0.14.1, Go 1.27.4 and Modal's Go client v0.12.0, and `make check` runs what CI runs.
- Each release attaches `epack-collector-modal.manifest.json`, which the binary prints with `--describe`: every field the collector can write, with its label, summary, kind, topic and level, the vendor page that explains it where one does, and for each level the question it answers and the access it needs, from `docs/schema/levels.json`. The schema now gives every number and true-or-false value a kind and a topic, and most other fields too, with `context` for identifiers, timestamps and notes on the collection that no reviewer judges.

## v0.2.4

- The collector is built on epack v0.12.2.

## v0.2.3

- The collector is built on epack v0.11.3.
- The members are left out with an `invalid_response` gap when Modal lists none, since a workspace always has its Owner, or lists a member with no user ID or role. Through v0.2.2 an empty list counted as no members, a member with no role counted as no admin, and a Member with no user ID could take a service user's role in a restricted environment and count as an admin.
- The environments, secrets, and apps are left out with a `permission_denied` gap when Modal lists no environments, since Modal hides an environment from a Member with No Access to it and shows the Owner and the Managers every one. So are the admin values in the access file that count a Member, with a `partial` gap. Through v0.2.2 an empty list counted as no environments, secrets, or apps, and a Member counted as an admin.
- The service users and proxy auth tokens are left out with an `invalid_response` gap when one has no creation time, which Modal reports for each, or a service user has no name. So are the credential counts and percentages in the access file. Through v0.2.2 a credential with no creation time left out only `rotation_overdue_credential_count` and `rotation_overdue_pct`, with a `partial` gap that named no call.
- The apps are left out with an `invalid_response` gap when an app has no state. Through v0.2.2 an app with no state counted as not deployed.
- The run fails with `invalid_response` when the sign-in's answer has no workspace ID. Through v0.2.2 the run wrote `workspace` without its `id`, which the schema requires from the audit level.

## v0.2.2

- In the access file, a Member counts as an admin when no restricted environment limits them, since they can then change or delete any app, secret or volume in the workspace. A restricted environment limits a Member whose role in it, their own or the environment's default member role, is anything but Contributor. In a workspace with a Member, the collector reads the environments and the roles in each restricted one at every level, including when `collect` lists only `access-posture`. When those roles can't be read, `admin_count`, `admin_share_pct` and `local_admin_count` are left out with a `partial` gap, and so is a present flag no known admin makes true.
- The collector is built on Go 1.26.11.

## v0.2.1

- The collector is built on epack v0.10.5.
- `workspace.id` in `artifacts/modal.details.json` is written from the audit level. A trust run writes the workspace's name only. The schema marks the ID `audit` and keeps it required for the runs that write it.
- The collector result's `targets` says what the run was pointed at: the workspace the token belongs to, at `workspace` in `artifacts/modal.details.json`, and the environments the token can see, at `environments.inventory`. An environment the run could not read in full, or a list of environments it could not read, marks the environments incomplete.

## v0.2.0

- Each run writes `artifacts/modal.access-posture.json` in the `evidencepack/access-posture@v1` format. It is built from the members, service users, and proxy auth tokens the collector already reads, so the token needs no new permission.
- In `modal.access-posture.json`, a member who signs in through SAML SSO counts as an SSO member, and every other member as signing in without SSO. Modal's API does not report whether the workspace requires SSO, so a member who signs in with GitHub or Google counts even when it does. The Owner and the Managers are the admins. `sign_in.sso_configured` is true when any member signs in through SAML SSO.
- In `modal.access-posture.json`, the service users and proxy auth tokens are the machine credentials. A credential created more than 90 days ago counts as overdue for rotation. When a credential has no creation time, `rotation_overdue_credential_count` and `rotation_overdue_pct` are left out with a `partial` gap. In a workspace without service users, a proxy auth token that works in every environment counts as unrestricted, and no credential counts as having write access.
- In `modal.access-posture.json`, `unused_credential_count` and `unused_pct` count the service users never used or last used more than 90 days ago. Modal does not report when a proxy auth token was used, so both are left out with an `unsupported` gap in a workspace with one.
- In `modal.access-posture.json`, each value Modal does not report is left out of every run with an `unsupported` gap. That gap does not make a run partial. These values are:
  - `sign_in.sso_required`, `mfa_required` and `scim_enabled`
  - MFA coverage for members and admins who sign in without SSO
  - external members
  - credentials that never expire
  - `root` and `connected_apps`. Modal has no root account.
- In `modal.access-posture.json`, the unrestricted credentials and those with write access are left out with a `not_read` gap in a workspace with service users. A service user's access comes from its role in each environment, and the collector reads roles only in restricted environments, from the audit level. A `not_read` gap does not make a run partial.
- In `modal.access-posture.json`, the counts are written from the audit level. The `*_present` flags and the percentages are written at every level. A percentage over no members or no credentials is null.
- The collector accepts the `collect` config key, which lists `access-posture`, `details`, or both. Calls that only a left-out kind needs are skipped. Before, a run with any `collect` key failed with `config_invalid`.
- The build file and `--capabilities` list `evidencepack/access-posture@v1` as the kind of evidence the collector writes.
- The collector result lists `Manager` as the permission the `modal.members.list` operation needs, at every level. A `permission_denied` gap on the members names it as before.
- The collector result lists `Manager` as the permission the `modal.service_users.list` operation needs too. Modal refuses a Member's token for that list. A `permission_denied` gap on the service users, and on the credential values in `modal.access-posture.json`, now names it.
- The detailed artifact moves from `artifacts/modal.json` to `artifacts/modal.details.json`, and `collect` lists it as `details`.
- A service user with no role in a restricted environment is left out of that environment's `roles`. Modal lists such a service user with No Access.
- With epack v0.10.0, a collector result below the audit level leaves out the tenant and the call and step counts. Its operations gain `retried`, `status_codes` and `error_codes`, and its steps gain `any_failed`, at every level.
