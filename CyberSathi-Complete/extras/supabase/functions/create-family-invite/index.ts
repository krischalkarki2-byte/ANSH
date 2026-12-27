import { requireUser } from "../_shared/auth.ts";
import { corsHeaders, errorMessage, json } from "../_shared/http.ts";

const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function makeCode(length = 8): string {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}
async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const { userId, admin } = await requireUser(request);
    const code = makeCode();
    const { data: connection, error: connectionError } = await admin
      .from("family_connections")
      .insert({ protected_user_id: userId, status: "pending" })
      .select("id")
      .single();
    if (connectionError || !connection) throw connectionError || new Error("Could not create invitation");

    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
    const { error: inviteError } = await admin.from("family_invites").insert({
      connection_id: connection.id,
      code_hash: await sha256(code),
      expires_at: expiresAt,
    });
    if (inviteError) {
      await admin.from("family_connections").delete().eq("id", connection.id);
      throw inviteError;
    }
    return json({ code, expires_at: expiresAt, connection_id: connection.id });
  } catch (error) {
    return json({ error: errorMessage(error) }, 400);
  }
});
