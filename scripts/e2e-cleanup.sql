-- Menghapus data yang dibuat oleh scripts/e2e.mjs (pengguna e2e-*@example.test beserta turunannya).
BEGIN;
DELETE FROM signatures WHERE document_id IN (SELECT d.id FROM signed_documents d JOIN users u ON u.id = d.user_id WHERE u.email LIKE 'e2e-%@example.test');
DELETE FROM signed_documents WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'e2e-%@example.test');
DELETE FROM users WHERE email LIKE 'e2e-%@example.test';
COMMIT;
