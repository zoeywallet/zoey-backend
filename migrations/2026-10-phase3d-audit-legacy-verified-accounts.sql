-- Zoey Wallet - Phase 3D: READ-ONLY AUDIT QUERY (not a migration; changes nothing).
-- STATUS: PROPOSED. NOT RUN anywhere. Running it against production needs your approval,
-- and should be done on a Neon branch (a copy) first.
--
-- WHY. Before Phase 3D, opening the emailed verification link verified an account on the spot.
-- So an account that someone registered with another person's address could have become
-- verified with the REGISTRANT'S password if the real owner clicked the link. New verifications
-- can no longer do that (backend/email_verification.py), but accounts verified under the old
-- flow cannot be told apart from legitimate ones by the code alone.
--
-- WHAT THIS LISTS. Email/password accounts (password set, never linked to Google) that are
-- verified and were created by self-serve signup -- the only population the old flow could
-- have affected. It returns counts and ids only, no emails or other personal data.
-- If the list is small, the simplest remedy is to ask those users to reset their password,
-- which re-establishes the credential through the mailbox and ends every earlier session.

SELECT count(*) AS verified_password_accounts_without_google
  FROM users
 WHERE email_verified = TRUE
   AND password_hash IS NOT NULL
   AND google_sub IS NULL;

SELECT id, created_at, updated_at
  FROM users
 WHERE email_verified = TRUE
   AND password_hash IS NOT NULL
   AND google_sub IS NULL
 ORDER BY created_at;
