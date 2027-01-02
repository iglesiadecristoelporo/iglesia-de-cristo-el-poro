// Consume un contador TOTP una sola vez mediante una actualización atómica en D1.
export async function consumeTotpCounter(db, counter, now = Date.now()) {
  if (!Number.isSafeInteger(counter) || counter < 0) return false;
  if (!Number.isFinite(now) || now < 0) return false;

  const result = await db.prepare(
    "UPDATE admin_security SET last_totp_counter = ?, updated_at = ? " +
    "WHERE id = 1 AND totp_enabled = 1 AND last_totp_counter < ?"
  ).bind(counter, Math.floor(now / 1000), counter).run();

  return result?.success === true && result?.meta?.changes === 1;
}
