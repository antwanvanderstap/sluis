# Writing playbooks

A playbook is a YAML file in `playbooks/`. It runs when an alert matches its `trigger`.

```yaml
id: known_bad_signin                # unique, used in the API
name: Sign-in from a known-bad IP   # shown to people
trigger:                            # every key must equal the alert's value
  source: identity
  rule: signin_from_flagged_ip
steps:
  - id: intel                       # unique within the playbook
    action: lookup_indicator        # see "Actions" below
    with: {value: "${alert.src_ip}"}
  - id: revoke
    action: revoke_sessions
    when: {path: steps.intel.confidence, gte: 60}   # optional condition
    approval: required                              # pause for a human
    explain: Log ${alert.user} out everywhere.      # what the approver sees
    with: {user: "${alert.user}"}
```

## References

- `${alert.field}`: a field from the incoming alert.
- `${steps.<id>.<field>}`: a result from an earlier step.
- A value that is *only* a reference keeps its type (number, list); inside text it becomes a string.

## Conditions (`when`)

`path` plus one or more of: `eq`, `ne`, `gte`, `lte`, `in`, `truthy`. If the condition is false the
step is recorded as skipped and the run continues.

## Approvals

`approval: required` pauses the run with status `waiting_approval`. The step appears on the approvals
page with its `explain` text. Approve continues the run; Deny stops it. Both are written to the audit
log with the approver's name.

## Practice mode

`SLUIS_DRY_RUN` is `true` by default. Actions then describe what they would do ("would revoke sign-in
sessions for ...") instead of calling any connector. Set it to `false` only when you've watched your
playbooks behave.

## Actions

| Action | Changes anything? | Result fields |
|---|---|---|
| `lookup_indicator` | no | `known_bad`, `confidence`, `sources`, `threats` |
| `notify` | sends a message | `sent` |
| `create_ticket` | opens a ticket | `ticket` |
| `revoke_sessions` | logs a user out | `revoked` |
| `block_indicator` | adds to the firewall EDL | `blocked` |

Every action also returns `summary`, a one-line description used in the audit log.
New actions are plain Python functions registered with `@action("name")` in `sluis/playbooks/actions.py`.
