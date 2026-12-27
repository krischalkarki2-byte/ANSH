import { requireUser, readJson } from "../_shared/auth.ts";
import { corsHeaders, errorMessage, json } from "../_shared/http.ts";

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const { userId, admin } = await requireUser(request);
    const body = await readJson(request);
    const code = typeof body.code === "string" ? body.code.trim().toUpperCase() : "";
    if (!/^[A-HJ-NP-Z2-9]{8}$/.test(code)) throw new Error("Invitation code format is invalid");

    const { data: invite, error: inviteError } = await admin.from("family_invites")
      .select("id, connection_id, expires_at")
      .eq("code_hash", await sha256(code))
      .is("used_at", null)
      .gt("expires_at", new Date().toISOString())
      .maybeSingle();
    if (inviteError || !invite) throw new Error("Invitation code is invalid, expired or already used");

    const { data: connection, error: connectionError } = await admin.from("family_connections")
      .select("id, protected_user_id, status")
      .eq("id", invite.connection_id)
      .maybeSingle();
    if (connectionError || !connection || connection.status !== "pending") throw new Error("Invitation is no longer available");
    if (connection.protected_user_id === userId) throw new Error("You cannot accept your own invitation");

    const { data: accepted, error: acceptError } = await admin.from("family_connections")
      .update({ family_user_id: userId, status: "accepted_by_family", accepted_at: new Date().toISOString() })
      .eq("id", connection.id)
      .eq("status", "pending")
      .select("id")
      .maybeSingle();
    if (acceptError || !accepted) throw new Error("Invitation was already accepted by another account");
    const { error: usedError } = await admin.from("family_invites").update({ used_at: new Date().toISOString() }).eq("id", invite.id);
    if (usedError) throw usedError;
    return json({ accepted: true, connection_id: connection.id, status: "accepted_by_family" });
  } catch (error) {
    return json({ error: errorMessage(error) }, 400);
  }
});
