# LDAP directories

Kivraid authenticates users against live LDAP directories (tested with
OpenLDAP and LLDAP) in addition to local accounts. Configure sources in
**Admin → Directories**.

## How it works

Users authenticate by **bind**: Kivraid binds to the directory as the user
to verify the password, so the directory's own password policy stays in
charge. On successful login, the user's profile, group memberships and
photo are read and mirrored into a local shadow row — everything except the
password, which is never stored.

Large directories are enumerated with **paged search** (RFC 2696, 500
entries per page), so a directory bigger than the server's size limit syncs
in full instead of being truncated at the first page. A manual sync is
available per directory from the admin UI.

## Group membership

The group filter supports both membership models with two placeholders:

- `{dn}` — for `groupOfNames` / `groupOfUniqueNames` (member is a DN).
- `{username}` — for `posixGroup` (`memberUid` is a bare username).

A filter may use either or both, e.g.:

```
(|(&(objectClass=groupOfNames)(member={dn}))(&(objectClass=posixGroup)(memberUid={username})))
```

## Service bind

The service account used for enumeration may bind **anonymously** if the
directory allows unauthenticated searches. Password write-back still works
in that case, because it uses the RFC 3062 Password Modify operation on the
**user's own** authenticated connection — the directory's ACLs decide
whether the change is allowed.

The saved bind password is only reused with the URL and TLS settings it was
entered for: pointing a directory at another server, or turning StartTLS or
certificate verification off, asks for it again.

## Password changes and resets

Two independent options on each directory let Kivraid write passwords.
They do not need the same permissions:

| Option | Used for | Who writes | Default |
| --- | --- | --- | --- |
| **Password write-back** | Users changing their password from their profile; the current password is required | The user, on their own connection | On |
| **Password reset** | "Forgot password" emails and resets by an administrator | The service account | Off |

Write-back needs no write permission for the service account. A reset does,
so it cannot work with an anonymous service bind, and the email flow also
needs SMTP to be configured. That permission lets the service account take
over any account it covers: grant it only if you enable **Password reset**.

Use `ldaps://` or StartTLS with either option, since passwords travel over
the connection.

**OpenLDAP** — users need write access to their own `userPassword`; add the
service account's line only for resets:

```
olcAccess: {0}to attrs=userPassword
  by self write
  by dn.exact="cn=kivraid,dc=example,dc=org" write
  by anonymous auth
  by * none
```

**LLDAP** — users can change their own password without further setup. For
resets, add the service account to the `lldap_password_manager` group, which
cannot change the passwords of LLDAP administrators.

**Active Directory** — neither option is supported: untick both.

## Email addresses

By default, applications receive `email_verified: false` for directory
users: whether the address can be trusted depends on who may write the
`mail` attribute. Many directories let users edit their own entry
(OpenLDAP's common `by self write` ACL, LLDAP's user settings), and a user
who sets someone else's address could then take over that person's account
in an application that links accounts by verified email.

Tick **Treat email addresses as verified** on a directory only when users
cannot change their own email attribute there. Directories configured
before this setting existed keep trusting their addresses, as they did
until then; review them.

## Removed and reassigned entries

Each directory account is bound to its entry's stable identifier
(`entryUUID` on OpenLDAP and LLDAP, `objectGUID` on Active Directory,
`nsUniqueId` on 389 Directory Server), recorded the first time the entry is
seen. If a username is freed in the directory and given to someone else,
the new entry cannot sign in as the old Kivraid account, which keeps its
subject, groups and administrator flag: the attempt is refused and logged,
and a sync skips it. Delete or rename the old account to let the new entry
in.

Applications refreshing their tokens are checked against the directory:
once a user is removed (or their username reassigned, or the directory
disabled), their refresh tokens stop working. If the directory cannot be
reached, the refresh goes ahead, so that an outage does not sign everyone
out.

## Read-only mirror

Directory-sourced users and groups appear under **Admin → Users** and
**Admin → Groups** alongside local ones, but stay read-only: only
Kivraid-side flags (administrator, active) can be changed on a directory
user.

Any group — local or directory — can be flagged **"Members are
administrators"**. The administrator role is then computed from membership
on top of the per-user flag, so flagging a synced LDAP group lets the
directory drive who administers Kivraid.

## Local fixtures for testing

An OpenLDAP instance seeded with users, plus LLDAP, is provided for manual
testing:

```sh
docker compose -f fixtures/ldap/docker-compose.yml up -d
```

Connection settings are documented in that compose file.
