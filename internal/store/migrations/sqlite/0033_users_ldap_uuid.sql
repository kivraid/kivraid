-- The directory's stable identifier of a directory user's entry (entryUUID,
-- objectGUID or nsUniqueId), recorded on first sight. A username freed in
-- the directory and given to someone else then no longer inherits the
-- account bound to the previous entry: its subject, groups, administrator
-- flag and consents. NULL until the user is next seen, or when the
-- directory exposes no such identifier.
ALTER TABLE users ADD COLUMN ldap_uuid TEXT;
