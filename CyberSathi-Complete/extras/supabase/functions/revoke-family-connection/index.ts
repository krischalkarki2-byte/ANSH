import { requireUser, readJson, requireUuid } from "../_shared/auth.ts";
import { corsHeaders, errorMessage, json } from "../_shared/http.ts";

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const { userId, admin } = await requireUser(request);
    const body = await readJson(request);
    const id = requireUuid(body.connection_id, "connection_id");
    const { data: connection, error: lookupError } = await admin.from("family_connections")
      .select("id, protected_user_id, family_user_id")
      .eq("id", id)
      .maybeSingle();
    if (lookupError || !connection) throw new Error("Connection not found");
    if (connection.protected_user_id !== userId && connection.family_user_id !== userId) {
      throw new Error("You are not a participant in this connection");
    }
    const { error } = await admin.from("family_connections")
      .update({ status: "revoked", revoked_at: new Date().toISOString() })
      .eq("id", id);
    if (error) throw error;
    return json({ revoked: true, connection_id: id });
  } catch (error) { return json({ error: errorMessage(error) }, 400); }
});
