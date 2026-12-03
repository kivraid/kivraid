-- Whether this directory's email addresses count as verified for the
-- email_verified claim. A directory where users can edit their own mail
-- attribute must not be trusted: a user could claim someone else's address
-- in the applications that link accounts by verified email. Directories
-- that already exist keep the previous behaviour (trusted); the admin form
-- leaves it off for new ones.
ALTER TABLE ldap_sources ADD COLUMN trust_email BOOLEAN NOT NULL DEFAULT TRUE;
