import { requireUser, readJson, requireUuid } from "../_shared/auth.ts";
import { corsHeaders, errorMessage, json } from "../_shared/http.ts";

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (request.method !== "POST") return json({ error: "Method not allowed" }, 405);
  try {
    const { userId, admin } = await requireUser(request);
    const body = await readJson(request);
    const id = requireUuid(body.connection_id, "connection_id");
    const { data, error } = await admin.from("family_connections")
      .update({ status: "active", approved_at: new Date().toISOString() })
      .eq("id", id)
      .eq("protected_user_id", userId)
      .eq("status", "accepted_by_family")
      .select("id, status")
      .maybeSingle();
    if (error || !data) throw new Error("Connection not found or not awaiting approval");
    return json({ approved: true, connection: data });
  } catch (error) { return json({ error: errorMessage(error) }, 400); }
});
