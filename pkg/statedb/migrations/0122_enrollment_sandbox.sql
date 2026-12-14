-- 0122_enrollment_sandbox: the sandbox limit an enrollment asks its device
-- for (Task 20553).
--
--   executor_enrollment_tokens.sandbox_json
--           Where the minting administrator asked the device to limit its
--           payloads to — {"mode":"container","runtime":"runsc"} — or '' for
--           no limit. The request travels in the enrollment bundle, and the
--           device checks it against the limit its own operator set before it
--           redeems the token; the limit itself lives on the device, which the
--           hub cannot change. The hub keeps the request to say when a device
--           it enrolled no longer reports it.
--
-- One column appended to a table no writer replaces (PutEnrollmentToken is an
-- upsert naming its columns, and the pool store's insert names its own), with
-- a default and no constraint: additive (schema_compat.go). A build before
-- this one never names it, and mints enrollments that ask for no limit.

ALTER TABLE executor_enrollment_tokens ADD COLUMN IF NOT EXISTS sandbox_json TEXT NOT NULL DEFAULT '';
